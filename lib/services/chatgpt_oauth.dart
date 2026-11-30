// "Sign in with ChatGPT" — use a ChatGPT Plus / Pro subscription as a Pyre
// provider instead of a pay-per-token API key.
//
// How it works (mirrors the official open-source Codex CLI login, which is the
// only OAuth client OpenAI exposes for subscription access):
//
//   1. PKCE authorization-code flow against https://auth.openai.com using the
//      public Codex client id. The redirect URI is the loopback address Codex
//      registered (`http://localhost:1455/auth/callback`), so Pyre stands up a
//      tiny HTTP listener on 127.0.0.1:1455 for the duration of the sign-in and
//      catches the browser's redirect. If the OS froze/killed that listener
//      while the browser was in front, the user can paste the redirected URL
//      (it carries the `code`) back into Pyre instead — same result.
//   2. The tokens (access + refresh + account id) are stored as ONE opaque
//      string in the provider's `apiKey` slot, so they ride the existing
//      OS-secure-storage path (Android Keystore) and never touch the plaintext
//      JSON blob. Refresh is automatic and single-flight per provider.
//   3. Chat requests go to the ChatGPT Codex backend
//      (`https://chatgpt.com/backend-api/codex/responses`) in the OpenAI
//      Responses dialect — see `_streamChatGpt` in chat_api.dart.
//
// Mobile-only by design (Android): the sign-in UI is gated in
// api_connections_screen.dart. This file is pure Dart + dart:io and has no
// Flutter UI dependency so the parsing/PKCE pieces are unit-testable.

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:crypto/crypto.dart' as crypto;
import 'package:flutter/foundation.dart' show debugPrint, visibleForTesting;
import 'package:http/http.dart' as http;

import '../models/models.dart';
import 'secure_keys.dart';

// ---------------------------------------------------------------------------
// Constants

/// Public OAuth client id of the open-source Codex CLI.
const String kChatGptClientId = 'app_EMoamEEZ73f0CkXaXp7hrann';
const String kChatGptIssuer = 'https://auth.openai.com';
const String kChatGptTokenUrl = '$kChatGptIssuer/oauth/token';
const String kChatGptAuthorizeUrl = '$kChatGptIssuer/oauth/authorize';

/// Default inference base. Requests go to `$base/responses`, the model
/// catalog lives at `$base/models`.
const String kChatGptCodexBaseUrl = 'https://chatgpt.com/backend-api/codex';

/// The loopback redirect the Codex client is registered with.
const int kChatGptCallbackPort = 1455;
const String kChatGptRedirectUri =
    'http://localhost:$kChatGptCallbackPort/auth/callback';
const String kChatGptScopes = 'openid profile email offline_access';

/// The backend gates model availability + request shape on the client
/// version and `originator`. Bump the version when OpenAI's catalog starts
/// hiding newer models behind a higher `minimal_client_version`.
const String kCodexClientVersion = '0.172.0';
const String kCodexOriginator = 'codex_cli_rs';

/// Prefix of the encoded credential blob kept in `ApiProvider.apiKey`.
const String kChatGptCredentialPrefix = 'pyre-chatgpt-oauth:v1:';

/// Fallback model when the live catalog can't be fetched.
const String kChatGptDefaultModel = 'gpt-5.5';

/// Context window used when the catalog doesn't say (every Codex model so far
/// is ≥ 272k).
const int kChatGptDefaultContextWindow = 272000;

/// Refresh this long before the access token actually expires.
const Duration _kRefreshSkew = Duration(minutes: 5);

// ---------------------------------------------------------------------------
// Errors

/// Raised for sign-in / refresh failures. [needsSignIn] is true when the
/// refresh token is dead (expired / revoked / reused) and only a fresh
/// browser sign-in can fix it.
class ChatGptAuthException implements Exception {
  final String message;
  final bool needsSignIn;
  final int? statusCode;

  /// Network-level failure (no HTTP response) — safe to retry, e.g. Android
  /// cut the socket while the app was in the background.
  final bool transient;
  ChatGptAuthException(
    this.message, {
    this.needsSignIn = false,
    this.statusCode,
    this.transient = false,
  });
  @override
  String toString() => message;
}

// ---------------------------------------------------------------------------
// JWT helpers (no signature check — we only read our own tokens' claims)

/// Decode the payload segment of a JWT. Returns null on anything malformed.
Map<String, dynamic>? decodeJwtPayload(String? jwt) {
  if (jwt == null) return null;
  final parts = jwt.split('.');
  if (parts.length < 2) return null;
  try {
    final norm = base64Url.normalize(parts[1]);
    final decoded = jsonDecode(utf8.decode(base64Url.decode(norm)));
    return decoded is Map ? decoded.cast<String, dynamic>() : null;
  } catch (_) {
    return null;
  }
}

Map<String, dynamic>? _authClaims(Map<String, dynamic>? payload) {
  final a = payload?['https://api.openai.com/auth'];
  return a is Map ? a.cast<String, dynamic>() : null;
}

String? _nonEmpty(dynamic v) => (v is String && v.trim().isNotEmpty) ? v : null;

// ---------------------------------------------------------------------------
// Credentials

class ChatGptCredentials {
  final String accessToken;
  final String refreshToken;
  final String? idToken;
  final String accountId;

  /// Epoch ms when [accessToken] stops working.
  final int expiresAtMs;

  /// Epoch ms when these tokens were minted — used to pick the fresher of two
  /// copies (in-memory vs. secure storage) after a refresh.
  final int obtainedAtMs;
  final String? email;
  final String? planType;

  const ChatGptCredentials({
    required this.accessToken,
    required this.refreshToken,
    required this.accountId,
    required this.expiresAtMs,
    required this.obtainedAtMs,
    this.idToken,
    this.email,
    this.planType,
  });

  bool isExpiringSoon([DateTime? now]) =>
      (now ?? DateTime.now()).millisecondsSinceEpoch >=
      expiresAtMs - _kRefreshSkew.inMilliseconds;

  /// Short human label: "kat@example.com · Plus".
  String get label {
    final plan = planType == null || planType!.isEmpty
        ? null
        : planType![0].toUpperCase() + planType!.substring(1);
    return [email ?? 'ChatGPT account', ?plan].join(' · ');
  }

  Map<String, dynamic> toJson() => {
    'access_token': accessToken,
    'refresh_token': refreshToken,
    if (idToken != null) 'id_token': idToken,
    'account_id': accountId,
    'expires_at': expiresAtMs,
    'obtained_at': obtainedAtMs,
    if (email != null) 'email': email,
    if (planType != null) 'plan_type': planType,
  };

  /// Encode for storage in `ApiProvider.apiKey`.
  String encode() => '$kChatGptCredentialPrefix${jsonEncode(toJson())}';

  /// Inverse of [encode]. Null for anything that isn't a Pyre ChatGPT blob.
  static ChatGptCredentials? decode(String? raw) {
    if (raw == null || !raw.startsWith(kChatGptCredentialPrefix)) return null;
    try {
      final j = jsonDecode(raw.substring(kChatGptCredentialPrefix.length));
      if (j is! Map) return null;
      final access = _nonEmpty(j['access_token']);
      final refresh = _nonEmpty(j['refresh_token']);
      if (access == null || refresh == null) return null;
      return ChatGptCredentials(
        accessToken: access,
        refreshToken: refresh,
        idToken: _nonEmpty(j['id_token']),
        accountId: (j['account_id'] as String?) ?? '',
        expiresAtMs: (j['expires_at'] as num?)?.toInt() ?? 0,
        obtainedAtMs: (j['obtained_at'] as num?)?.toInt() ?? 0,
        email: _nonEmpty(j['email']),
        planType: _nonEmpty(j['plan_type']),
      );
    } catch (_) {
      return null;
    }
  }

  /// Build from an `/oauth/token` response. [previous] supplies values the
  /// refresh grant may omit (refresh token, id token, account id).
  factory ChatGptCredentials.fromTokenResponse(
    Map<String, dynamic> j, {
    ChatGptCredentials? previous,
    DateTime? now,
  }) {
    final t = (now ?? DateTime.now()).millisecondsSinceEpoch;
    final access = _nonEmpty(j['access_token']);
    if (access == null) {
      throw ChatGptAuthException('Sign-in response had no access token.');
    }
    final refresh = _nonEmpty(j['refresh_token']) ?? previous?.refreshToken;
    if (refresh == null) {
      throw ChatGptAuthException(
        'Sign-in response had no refresh token — try signing in again.',
      );
    }
    final idToken = _nonEmpty(j['id_token']) ?? previous?.idToken;
    final idClaims = decodeJwtPayload(idToken);
    final accessClaims = decodeJwtPayload(access);
    final accountId =
        _nonEmpty(_authClaims(idClaims)?['chatgpt_account_id']) ??
        _nonEmpty(_authClaims(accessClaims)?['chatgpt_account_id']) ??
        previous?.accountId ??
        '';
    final plan =
        _nonEmpty(_authClaims(idClaims)?['chatgpt_plan_type']) ??
        _nonEmpty(_authClaims(accessClaims)?['chatgpt_plan_type']) ??
        previous?.planType;
    final profile = accessClaims?['https://api.openai.com/profile'];
    final email =
        _nonEmpty(idClaims?['email']) ??
        (profile is Map ? _nonEmpty(profile['email']) : null) ??
        previous?.email;
    // Expiry: prefer `expires_in`, then the access token's own `exp`, else
    // assume one hour (conservative — we just refresh a bit early).
    int expiresAt;
    final expiresIn = j['expires_in'];
    final exp = accessClaims?['exp'];
    if (expiresIn is num && expiresIn > 0) {
      expiresAt = t + (expiresIn * 1000).toInt();
    } else if (exp is num && exp > 0) {
      expiresAt = (exp * 1000).toInt();
    } else {
      expiresAt = t + const Duration(hours: 1).inMilliseconds;
    }
    return ChatGptCredentials(
      accessToken: access,
      refreshToken: refresh,
      idToken: idToken,
      accountId: accountId,
      expiresAtMs: expiresAt,
      obtainedAtMs: t,
      email: email,
      planType: plan,
    );
  }
}

/// True when [p] is a ChatGPT-subscription provider.
bool isChatGptProvider(ApiProvider p) => p.format == ApiFormat.chatgpt;

/// The base URL to use for a ChatGPT provider (its own if set, else default).
String chatGptBaseUrl(ApiProvider p) {
  final b = p.baseUrl.trim();
  final base = b.isEmpty ? kChatGptCodexBaseUrl : b;
  return base.endsWith('/') ? base.substring(0, base.length - 1) : base;
}

// ---------------------------------------------------------------------------
// PKCE + authorize URL

class PkceCodes {
  final String verifier;
  final String challenge;
  const PkceCodes(this.verifier, this.challenge);
}

String _b64UrlNoPad(List<int> bytes) =>
    base64Url.encode(bytes).replaceAll('=', '');

String _randomUrlSafe(int byteCount, [Random? rng]) {
  final r = rng ?? Random.secure();
  return _b64UrlNoPad(List<int>.generate(byteCount, (_) => r.nextInt(256)));
}

/// RFC 7636 S256 challenge for [verifier].
String pkceChallengeFor(String verifier) =>
    _b64UrlNoPad(crypto.sha256.convert(ascii.encode(verifier)).bytes);

PkceCodes generatePkce([Random? rng]) {
  final verifier = _randomUrlSafe(64, rng);
  return PkceCodes(verifier, pkceChallengeFor(verifier));
}

String generateOAuthState([Random? rng]) => _randomUrlSafe(32, rng);

Uri buildChatGptAuthorizeUrl({
  required PkceCodes pkce,
  required String state,
  String redirectUri = kChatGptRedirectUri,
}) {
  return Uri.parse(kChatGptAuthorizeUrl).replace(
    queryParameters: {
      'response_type': 'code',
      'client_id': kChatGptClientId,
      'redirect_uri': redirectUri,
      'scope': kChatGptScopes,
      'code_challenge': pkce.challenge,
      'code_challenge_method': 'S256',
      'id_token_add_organizations': 'true',
      'codex_cli_simplified_flow': 'true',
      'state': state,
      'originator': kCodexOriginator,
    },
  );
}

/// Pull the authorization code out of whatever the user pasted (the full
/// redirect URL, just its query string, or the bare code) or out of the
/// loopback request's query. Verifies [expectedState] when the input carries
/// a state. Throws [ChatGptAuthException] for OAuth errors / mismatches.
String extractAuthorizationCode(String input, {required String expectedState}) {
  final raw = input.trim();
  if (raw.isEmpty) throw ChatGptAuthException('Nothing was pasted.');
  Map<String, String> params = const {};
  if (raw.contains('code=') || raw.contains('error=')) {
    var q = raw;
    final qi = raw.indexOf('?');
    if (qi >= 0) q = raw.substring(qi + 1);
    final hi = q.indexOf('#');
    if (hi >= 0) q = q.substring(0, hi);
    try {
      params = Uri.splitQueryString(q);
    } catch (_) {
      params = const {};
    }
  }
  if (params.isEmpty) {
    // A bare code (no URL / query) — accept it as-is.
    if (raw.contains(' ') || raw.contains('/')) {
      throw ChatGptAuthException(
        "That doesn't look like the sign-in link. Copy the whole address "
        'from the browser bar (it starts with http://localhost:1455).',
      );
    }
    return raw;
  }
  final err = params['error'];
  if (err != null && err.isNotEmpty) {
    final desc = params['error_description'];
    throw ChatGptAuthException(
      'Sign-in failed: ${desc != null && desc.isNotEmpty ? desc : err}',
    );
  }
  final state = params['state'];
  if (state != null && state != expectedState) {
    throw ChatGptAuthException(
      'That link is from a different sign-in attempt. Start over and use '
      'the newest link.',
    );
  }
  final code = params['code'];
  if (code == null || code.isEmpty) {
    throw ChatGptAuthException('No sign-in code found in that link.');
  }
  return code;
}

// ---------------------------------------------------------------------------
// Token endpoint calls

@visibleForTesting
String chatGptTokenUrlOverride = '';

String get _tokenUrl => chatGptTokenUrlOverride.isNotEmpty
    ? chatGptTokenUrlOverride
    : kChatGptTokenUrl;

String _tokenErrorMessage(http.Response resp) {
  String? code;
  String? desc;
  try {
    final j = jsonDecode(resp.body);
    if (j is Map) {
      final e = j['error'];
      if (e is Map) {
        code = _nonEmpty(e['code']) ?? _nonEmpty(e['type']);
        desc = _nonEmpty(e['message']);
      } else {
        code = _nonEmpty(e);
        desc = _nonEmpty(j['error_description']);
      }
    }
  } catch (_) {}
  return [?code, ?desc].join(': ');
}

/// Exchange the authorization [code] for tokens.
Future<ChatGptCredentials> exchangeChatGptCode({
  required String code,
  required PkceCodes pkce,
  String redirectUri = kChatGptRedirectUri,
  http.Client? client,
}) async {
  final c = client ?? http.Client();
  try {
    final resp = await c
        .post(
          Uri.parse(_tokenUrl),
          headers: {'Content-Type': 'application/x-www-form-urlencoded'},
          body: {
            'grant_type': 'authorization_code',
            'code': code,
            'redirect_uri': redirectUri,
            'client_id': kChatGptClientId,
            'code_verifier': pkce.verifier,
          },
        )
        .timeout(const Duration(seconds: 45));
    if (resp.statusCode >= 400) {
      final detail = _tokenErrorMessage(resp);
      throw ChatGptAuthException(
        'Token exchange failed (HTTP ${resp.statusCode})'
        '${detail.isEmpty ? '' : ' — $detail'}. Sign-in codes are single-use '
        'and expire quickly; start the sign-in again.',
        statusCode: resp.statusCode,
      );
    }
    final j = jsonDecode(resp.body);
    if (j is! Map) throw ChatGptAuthException('Unexpected token response.');
    final creds = ChatGptCredentials.fromTokenResponse(
      j.cast<String, dynamic>(),
    );
    if (creds.accountId.isEmpty) {
      throw ChatGptAuthException(
        'Signed in, but this account has no ChatGPT workspace attached. '
        'Make sure the account has an active ChatGPT plan.',
      );
    }
    return creds;
  } on ChatGptAuthException {
    rethrow;
  } on TimeoutException {
    throw ChatGptAuthException('Timed out talking to auth.openai.com.',
        transient: true);
  } catch (e) {
    throw ChatGptAuthException('Could not reach auth.openai.com ($e).',
        transient: true);
  } finally {
    if (client == null) c.close();
  }
}

/// Use the refresh token to mint a new access token.
Future<ChatGptCredentials> refreshChatGptCredentials(
  ChatGptCredentials current, {
  http.Client? client,
}) async {
  final c = client ?? http.Client();
  try {
    final resp = await c
        .post(
          Uri.parse(_tokenUrl),
          headers: {'Content-Type': 'application/json'},
          body: jsonEncode({
            'client_id': kChatGptClientId,
            'grant_type': 'refresh_token',
            'refresh_token': current.refreshToken,
            'scope': 'openid profile email',
          }),
        )
        .timeout(const Duration(seconds: 45));
    if (resp.statusCode >= 400) {
      final detail = _tokenErrorMessage(resp);
      final lower = detail.toLowerCase();
      final permanent =
          resp.statusCode == 401 ||
          lower.contains('refresh_token_expired') ||
          lower.contains('refresh_token_reused') ||
          lower.contains('refresh_token_invalidated') ||
          lower.contains('invalid_grant');
      throw ChatGptAuthException(
        permanent
            ? 'Your ChatGPT sign-in has expired or was revoked. Open API '
                  'Connections and sign in with ChatGPT again.'
            : 'Could not refresh the ChatGPT session (HTTP ${resp.statusCode}'
                  '${detail.isEmpty ? '' : ': $detail'}).',
        needsSignIn: permanent,
        statusCode: resp.statusCode,
      );
    }
    final j = jsonDecode(resp.body);
    if (j is! Map) throw ChatGptAuthException('Unexpected refresh response.');
    return ChatGptCredentials.fromTokenResponse(
      j.cast<String, dynamic>(),
      previous: current,
    );
  } on ChatGptAuthException {
    rethrow;
  } on TimeoutException {
    throw ChatGptAuthException('Timed out refreshing the ChatGPT session.');
  } catch (e) {
    throw ChatGptAuthException('Could not refresh the ChatGPT session ($e).');
  } finally {
    if (client == null) c.close();
  }
}

// ---------------------------------------------------------------------------
// Live credential manager (single-flight refresh, persistence)

class ChatGptAuth {
  ChatGptAuth._();

  /// Freshest known credentials per ChatGPT ACCOUNT (not per provider): two
  /// connections signed in to the same account (e.g. a duplicate kept for a
  /// different model) share one rotating refresh token, so they must share
  /// one live copy or each refresh would invalidate the other. Wins over a
  /// stale copy in a provider object by `obtainedAtMs`.
  static final Map<String, ChatGptCredentials> _live = {};
  static final Map<String, Future<ChatGptCredentials>> _inflight = {};

  /// Set by AppStore so a refresh updates EVERY provider record signed in to
  /// that account (in memory + secure storage) without bumping sync mtimes —
  /// tokens never sync.
  static void Function(String accountKey, String encoded)? onCredentialsChanged;

  static String _key(ApiProvider p, ChatGptCredentials? c) =>
      (c != null && c.accountId.isNotEmpty) ? c.accountId : 'provider:${p.id}';

  /// Account key for credentials (what [onCredentialsChanged] receives).
  static String accountKeyFor(ChatGptCredentials c, String providerId) =>
      c.accountId.isNotEmpty ? c.accountId : 'provider:$providerId';

  /// Per-process session id (Codex sends one per conversation thread).
  static final String sessionId = _uuidV4();

  /// Test hook: http client used for refreshes.
  @visibleForTesting
  static http.Client Function()? clientFactory;

  @visibleForTesting
  static void resetForTest() {
    _live.clear();
    _inflight.clear();
    onCredentialsChanged = null;
    clientFactory = null;
  }

  /// Current credentials for [p], or null when not signed in.
  static ChatGptCredentials? current(ApiProvider p) {
    final stored = ChatGptCredentials.decode(p.apiKey);
    if (stored == null) return null; // signed out → never resurrect
    final live = _live[_key(p, stored)];
    if (live == null) return stored;
    return live.obtainedAtMs >= stored.obtainedAtMs ? live : stored;
  }

  /// Record brand-new credentials (fresh sign-in).
  static void remember(String providerId, ChatGptCredentials c) {
    _live[accountKeyFor(c, providerId)] = c;
  }

  /// Return usable credentials, refreshing first when they're about to
  /// expire (or always when [force] — used after a 401).
  static Future<ChatGptCredentials> ensureFresh(
    ApiProvider p, {
    bool force = false,
  }) async {
    final c = current(p);
    if (c == null) {
      throw ChatGptAuthException(
        'Not signed in to ChatGPT. Open API Connections, edit this '
        'connection and tap "Sign in with ChatGPT".',
        needsSignIn: true,
      );
    }
    if (!force && !c.isExpiringSoon()) return c;
    final k = _key(p, c);
    final pending = _inflight[k];
    if (pending != null) return pending;
    final fut = _refreshAndPersist(p, c, k);
    _inflight[k] = fut;
    try {
      return await fut;
    } finally {
      if (identical(_inflight[k], fut)) _inflight.remove(k);
    }
  }

  static Future<ChatGptCredentials> _refreshAndPersist(
    ApiProvider p,
    ChatGptCredentials c,
    String key,
  ) async {
    final client = clientFactory?.call();
    try {
      final next = await refreshChatGptCredentials(c, client: client);
      _live[key] = next;
      final enc = next.encode();
      p.apiKey = enc;
      // Persist so a restart doesn't resurrect the (now rotated) old refresh
      // token. Fire-and-forget semantics of SecureKeys are fine here — the
      // in-memory copy is already authoritative for this session.
      try {
        await SecureKeys.write(p.id, enc);
      } catch (e) {
        debugPrint('[ChatGptAuth] persisting refreshed token failed: $e');
      }
      try {
        onCredentialsChanged?.call(key, enc);
      } catch (_) {}
      return next;
    } finally {
      client?.close();
    }
  }
}

String _uuidV4() {
  final r = Random.secure();
  final b = List<int>.generate(16, (_) => r.nextInt(256));
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  final h = b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();
  return '${h.substring(0, 8)}-${h.substring(8, 12)}-${h.substring(12, 16)}-'
      '${h.substring(16, 20)}-${h.substring(20)}';
}

/// Headers every request to the Codex backend carries.
Map<String, String> chatGptBackendHeaders(ChatGptCredentials c) => {
  'Authorization': 'Bearer ${c.accessToken}',
  if (c.accountId.isNotEmpty) 'ChatGPT-Account-ID': c.accountId,
  'OpenAI-Beta': 'responses=experimental',
  'originator': kCodexOriginator,
  'version': kCodexClientVersion,
  'session_id': ChatGptAuth.sessionId,
  'User-Agent': '$kCodexOriginator/$kCodexClientVersion (Android; Pyre)',
};

// ---------------------------------------------------------------------------
// Model catalog

class ChatGptModelInfo {
  final String slug;
  final String displayName;
  final String description;
  final int? contextWindow;
  final String? defaultReasoningEffort;
  final List<String> reasoningEfforts;
  final bool supportsImages;
  final int priority;
  const ChatGptModelInfo({
    required this.slug,
    this.displayName = '',
    this.description = '',
    this.contextWindow,
    this.defaultReasoningEffort,
    this.reasoningEfforts = const [],
    this.supportsImages = true,
    this.priority = 1000,
  });
  String get label => displayName.isEmpty ? slug : displayName;
}

/// Shipped fallback, used when the live catalog can't be reached. The live
/// list (fetched with the user's token) always wins.
const List<ChatGptModelInfo> kChatGptFallbackModels = [
  ChatGptModelInfo(
    slug: 'gpt-6.2-sol',
    displayName: 'GPT-6.2-Sol',
    contextWindow: 500000,
    priority: 1,
  ),
  ChatGptModelInfo(
    slug: 'gpt-6.2-astra',
    displayName: 'GPT-6.2-Astra',
    contextWindow: 272000,
    priority: 2,
  ),
  ChatGptModelInfo(
    slug: 'gpt-6.1-terra',
    displayName: 'GPT-6.1 Terra',
    contextWindow: 500000,
    priority: 3,
  ),
  ChatGptModelInfo(
    slug: 'gpt-6.1-sol',
    displayName: 'GPT-6.1-Sol',
    contextWindow: 500000,
    priority: 4,
  ),
  ChatGptModelInfo(
    slug: 'gpt-6-astra',
    displayName: 'GPT-6-Astra',
    contextWindow: 272000,
    priority: 5,
  ),
  ChatGptModelInfo(
    slug: 'gpt-6-sol',
    displayName: 'GPT-6-Sol',
    contextWindow: 272000,
    priority: 6,
  ),
  ChatGptModelInfo(
    slug: 'gpt-6-luna',
    displayName: 'GPT-6-Luna',
    contextWindow: 272000,
    priority: 7,
  ),
  ChatGptModelInfo(
    slug: 'gpt-5.6-sol',
    displayName: 'GPT-5.6-Sol',
    contextWindow: 272000,
    priority: 8,
  ),
  ChatGptModelInfo(
    slug: 'gpt-5.6-terra',
    displayName: 'GPT-5.6-Terra',
    contextWindow: 272000,
    priority: 9,
  ),
  ChatGptModelInfo(
    slug: 'gpt-5.6-luna',
    displayName: 'GPT-5.6-Luna',
    contextWindow: 272000,
    priority: 10,
  ),
  ChatGptModelInfo(
    slug: 'gpt-5.5',
    displayName: 'GPT-5.5',
    contextWindow: 272000,
    priority: 13,
  ),
];

/// Parse the Codex `/models` catalog (`{"models": [...]}`). Hidden models are
/// dropped; result is sorted by the backend's priority. Pure.
List<ChatGptModelInfo> parseChatGptModelCatalog(dynamic body) {
  final list = body is Map ? body['models'] : body;
  if (list is! List) return const [];
  final out = <ChatGptModelInfo>[];
  for (final m in list) {
    if (m is! Map) continue;
    final slug = _nonEmpty(m['slug']);
    if (slug == null) continue;
    final vis = m['visibility'];
    if (vis is String && vis != 'list') continue;
    final efforts = <String>[];
    final levels = m['supported_reasoning_levels'];
    if (levels is List) {
      for (final l in levels) {
        final e = l is Map ? l['effort'] : l;
        if (e is String && e.isNotEmpty) efforts.add(e);
      }
    }
    final mods = m['input_modalities'];
    out.add(
      ChatGptModelInfo(
        slug: slug,
        displayName: (m['display_name'] as String?) ?? '',
        description: (m['description'] as String?) ?? '',
        contextWindow: (m['context_window'] as num?)?.toInt(),
        defaultReasoningEffort: _nonEmpty(m['default_reasoning_level']),
        reasoningEfforts: efforts,
        supportsImages: mods is! List || mods.contains('image'),
        priority: (m['priority'] as num?)?.toInt() ?? 1000,
      ),
    );
  }
  out.sort((a, b) => a.priority.compareTo(b.priority));
  return out;
}

final Map<String, List<ChatGptModelInfo>> _catalogCache = {};

/// Fetch the models this account can use. Falls back to
/// [kChatGptFallbackModels] on any failure when [fallback] is true; otherwise
/// rethrows so the picker can show the error.
Future<List<ChatGptModelInfo>> fetchChatGptModels(
  ApiProvider p, {
  bool refresh = false,
  bool fallback = true,
}) async {
  final key = p.id;
  if (!refresh && _catalogCache.containsKey(key)) return _catalogCache[key]!;
  try {
    final creds = await ChatGptAuth.ensureFresh(p);
    final url = Uri.parse(
      '${chatGptBaseUrl(p)}/models',
    ).replace(queryParameters: {'client_version': kCodexClientVersion});
    final resp = await http
        .get(url, headers: chatGptBackendHeaders(creds))
        .timeout(const Duration(seconds: 15));
    if (resp.statusCode >= 400) {
      throw ChatGptAuthException(
        'Model list request failed (HTTP ${resp.statusCode}).',
        statusCode: resp.statusCode,
      );
    }
    final models = parseChatGptModelCatalog(jsonDecode(resp.body));
    if (models.isEmpty) throw ChatGptAuthException('Model list was empty.');
    _catalogCache[key] = models;
    return models;
  } catch (e) {
    if (!fallback) rethrow;
    debugPrint('[ChatGPT] model catalog fetch failed, using fallback: $e');
    return kChatGptFallbackModels;
  }
}

/// Best-known info for [slug] from the cached catalog / fallback list.
ChatGptModelInfo? chatGptModelInfoFor(String providerId, String slug) {
  for (final list in [?_catalogCache[providerId], kChatGptFallbackModels]) {
    for (final m in list) {
      if (m.slug == slug) return m;
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// Interactive sign-in session

/// One browser sign-in attempt. Create with [ChatGptLoginSession.start], open
/// [authorizeUrl] in the browser, then await [result]. The loopback listener
/// completes it automatically; [completeWithPasted] is the manual fallback.
class ChatGptLoginSession {
  final PkceCodes pkce;
  final String state;
  final Uri authorizeUrl;
  final http.Client? _client;
  HttpServer? _server;
  // Best-effort twin on ::1 — some browsers resolve `localhost` to IPv6 first.
  HttpServer? _server6;
  final Completer<ChatGptCredentials> _done = Completer<ChatGptCredentials>();
  final Completer<String> _code = Completer<String>();
  bool _exchanging = false;

  ChatGptLoginSession._(this.pkce, this.state, this._client)
    : authorizeUrl = buildChatGptAuthorizeUrl(pkce: pkce, state: state);

  /// Whether the loopback listener is up (false → paste-only).
  bool get listening => _server != null;

  /// The port the listener is bound to (null when not listening).
  int? get port => _server?.port;

  /// Why the listener couldn't start, if it couldn't.
  String? listenError;

  Future<ChatGptCredentials> get result => _done.future;
  bool get isComplete => _done.isCompleted;

  /// Completes when the browser hands the authorization code to the loopback
  /// listener. The code is NOT exchanged automatically: at that moment Pyre
  /// is usually still in the background behind the browser, and Android
  /// aborts background network sockets ("Software caused connection abort").
  /// The UI calls [finish] once the app is back in the foreground.
  Future<String> get code => _code.future;
  bool get hasCode => _code.isCompleted;

  static Future<ChatGptLoginSession> start({
    http.Client? client,
    int port = kChatGptCallbackPort,
  }) async {
    final s = ChatGptLoginSession._(
      generatePkce(),
      generateOAuthState(),
      client,
    );
    try {
      s._server = await HttpServer.bind(InternetAddress.loopbackIPv4, port);
      s._server!.listen(s._handle, onError: (_) {});
    } catch (e) {
      // Port busy (another Codex-style app mid-login?) — paste still works.
      s.listenError = 'Could not listen on port $port ($e).';
    }
    if (s._server != null) {
      try {
        s._server6 = await HttpServer.bind(
            InternetAddress.loopbackIPv6, s._server!.port,
            v6Only: true);
        s._server6!.listen(s._handle, onError: (_) {});
      } catch (_) {
        // No IPv6 loopback on this device — IPv4 alone is fine.
      }
    }
    return s;
  }

  Future<void> _handle(HttpRequest req) async {
    final res = req.response;
    try {
      if (req.uri.path != '/auth/callback') {
        res.statusCode = HttpStatus.notFound;
        res.write('Not found');
        await res.close();
        return;
      }
      String? error;
      try {
        final c = extractAuthorizationCode(req.uri.query, expectedState: state);
        if (!_code.isCompleted) _code.complete(c);
      } catch (e) {
        error = e.toString();
      }
      res.statusCode = HttpStatus.ok;
      res.headers.contentType = ContentType.html;
      res.write(_callbackPage(error));
      await res.close();
      if (error == null) unawaited(_closeServer());
    } catch (_) {
      try {
        await res.close();
      } catch (_) {}
    }
  }

  /// Manual fallback: the user pasted the redirect URL (or the code).
  Future<ChatGptCredentials> completeWithPasted(String input) {
    final c = extractAuthorizationCode(input, expectedState: state);
    if (!_code.isCompleted) _code.complete(c);
    return finish(c);
  }

  /// Exchange [code] for tokens (call with the app in the foreground).
  /// Network-level failures are retried a few times with a short backoff —
  /// a just-resumed app can take a moment to get its connectivity back.
  /// Safe to call again after a failure (the UI's "Try again").
  Future<ChatGptCredentials> finish(
    String code, {
    int attempts = 3,
    Duration backoff = const Duration(seconds: 2),
  }) async {
    if (_done.isCompleted) return result;
    if (_exchanging) {
      throw ChatGptAuthException('Already finishing the sign-in — hang on.');
    }
    _exchanging = true;
    try {
      for (var i = 1;; i++) {
        try {
          final creds = await exchangeChatGptCode(
            code: code,
            pkce: pkce,
            client: _client,
          );
          if (!_done.isCompleted) _done.complete(creds);
          return creds;
        } on ChatGptAuthException catch (e) {
          if (!e.transient || i >= attempts) rethrow;
          await Future<void>.delayed(backoff * i);
        }
      }
    } finally {
      _exchanging = false;
    }
  }

  Future<void> cancel() async {
    await _closeServer();
    if (!_done.isCompleted) {
      _done.completeError(ChatGptAuthException('Sign-in cancelled.'));
    }
  }

  Future<void> _closeServer() async {
    for (final s in [_server, _server6]) {
      try {
        await s?.close(force: true);
      } catch (_) {}
    }
    _server = null;
    _server6 = null;
  }

  static String _callbackPage(String? error) {
    final ok = error == null;
    final title = ok ? 'Almost done!' : 'Sign-in problem';
    final body = ok
        ? 'Switch back to Pyre — it finishes connecting your ChatGPT account '
            'as soon as it\'s on screen. You can close this tab.'
        : const HtmlEscape().convert(error);
    return '<!doctype html><html><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<title>$title</title><style>'
        'body{font-family:system-ui,sans-serif;background:#16120f;color:#f3e9e1;'
        'display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0}'
        '.c{max-width:420px;padding:28px;text-align:center}'
        'h1{font-size:22px;color:${ok ? '#ff8a3d' : '#ff6b6b'}}'
        'p{line-height:1.5;color:#cdbfb4}'
        '</style></head><body><div class="c"><h1>$title</h1><p>$body</p>'
        '</div></body></html>';
  }
}
