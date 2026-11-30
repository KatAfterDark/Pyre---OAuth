@TestOn('vm')
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:pyre/models/models.dart';
import 'package:pyre/services/chat_api.dart';
import 'package:pyre/services/chatgpt_oauth.dart';

/// ChatGPT subscription (OAuth) provider: PKCE, callback parsing, credential
/// encoding, Responses-body translation, SSE parsing, client-side stop
/// sequences, and an end-to-end stream against a fake Codex backend +
/// token endpoint on loopback.

String _b64(Map<String, dynamic> m) =>
    base64Url.encode(utf8.encode(jsonEncode(m))).replaceAll('=', '');

/// Unsigned JWT with the given payload — enough for claim parsing.
String fakeJwt(Map<String, dynamic> payload) =>
    '${_b64({'alg': 'none'})}.${_b64(payload)}.sig';

Map<String, dynamic> tokenResponse({
  String access = 'acc-1',
  String refresh = 'ref-1',
  int expiresIn = 3600,
  String account = 'acct-123',
}) =>
    {
      'access_token': fakeJwt({
        'exp': 4102444800,
        'https://api.openai.com/auth': {
          'chatgpt_account_id': account,
          'chatgpt_plan_type': 'plus',
        },
        'tag': access,
      }),
      'refresh_token': refresh,
      'id_token': fakeJwt({
        'email': 'kat@example.com',
        'https://api.openai.com/auth': {
          'chatgpt_account_id': account,
          'chatgpt_plan_type': 'plus',
        },
      }),
      'expires_in': expiresIn,
    };

ChatGptCredentials creds({
  String access = 'access-token-abc',
  String refresh = 'refresh-token-xyz',
  int expiresAtMs = 4102444800000,
  int obtainedAtMs = 1,
}) =>
    ChatGptCredentials(
      accessToken: access,
      refreshToken: refresh,
      accountId: 'acct-123',
      expiresAtMs: expiresAtMs,
      obtainedAtMs: obtainedAtMs,
      email: 'kat@example.com',
      planType: 'plus',
    );

void main() {
  tearDown(() {
    ChatGptAuth.resetForTest();
    chatGptTokenUrlOverride = '';
  });

  group('PKCE + authorize URL', () {
    test('S256 challenge = base64url(sha256(verifier)) without padding', () {
      // Vector computed independently (Python hashlib + urlsafe_b64encode).
      expect(
        pkceChallengeFor('dBjftJeZ4CVP-mJ92K27uhbUJU1p1r_wW1gFWFOEjXk'),
        'ngF5GsXcbwljx6u133FFr3Xht9xooA_DuaX_3QwODtc',
      );
    });

    test('generated verifier is url-safe and challenge is derived from it', () {
      final p = generatePkce();
      expect(p.verifier, matches(RegExp(r'^[A-Za-z0-9_-]{43,128}$')));
      expect(p.challenge, pkceChallengeFor(p.verifier));
    });

    test('authorize URL carries the Codex client + PKCE + state', () {
      const pkce = PkceCodes('v', 'challenge-1');
      final u = buildChatGptAuthorizeUrl(pkce: pkce, state: 'st-1');
      expect(u.host, 'auth.openai.com');
      expect(u.path, '/oauth/authorize');
      final q = u.queryParameters;
      expect(q['client_id'], kChatGptClientId);
      expect(q['redirect_uri'], kChatGptRedirectUri);
      expect(q['response_type'], 'code');
      expect(q['code_challenge'], 'challenge-1');
      expect(q['code_challenge_method'], 'S256');
      expect(q['state'], 'st-1');
      expect(q['scope'], contains('offline_access'));
      expect(q['codex_cli_simplified_flow'], 'true');
      expect(q['originator'], kCodexOriginator);
    });
  });

  group('extractAuthorizationCode', () {
    test('full redirect URL', () {
      expect(
        extractAuthorizationCode(
          'http://localhost:1455/auth/callback?code=abc123&scope=x&state=s1',
          expectedState: 's1',
        ),
        'abc123',
      );
    });

    test('bare query string and bare code', () {
      expect(
          extractAuthorizationCode('code=zz&state=s1', expectedState: 's1'),
          'zz');
      expect(extractAuthorizationCode('  rawcode  ', expectedState: 's1'),
          'rawcode');
    });

    test('state mismatch is rejected', () {
      expect(
        () => extractAuthorizationCode('?code=a&state=other',
            expectedState: 's1'),
        throwsA(isA<ChatGptAuthException>()),
      );
    });

    test('OAuth error is surfaced with its description', () {
      expect(
        () => extractAuthorizationCode(
            '?error=access_denied&error_description=Nope&state=s1',
            expectedState: 's1'),
        throwsA(predicate((e) => e.toString().contains('Nope'))),
      );
    });

    test('random text is rejected', () {
      expect(
        () => extractAuthorizationCode('https://example.com/whatever',
            expectedState: 's1'),
        throwsA(isA<ChatGptAuthException>()),
      );
    });
  });

  group('credentials', () {
    test('parsed from a token response (claims, expiry, email, plan)', () {
      final now = DateTime.fromMillisecondsSinceEpoch(1000000);
      final c = ChatGptCredentials.fromTokenResponse(tokenResponse(),
          now: now);
      expect(c.accountId, 'acct-123');
      expect(c.planType, 'plus');
      expect(c.email, 'kat@example.com');
      expect(c.refreshToken, 'ref-1');
      expect(c.expiresAtMs, 1000000 + 3600 * 1000);
      expect(c.label, 'kat@example.com · Plus');
    });

    test('refresh response without refresh_token keeps the previous one', () {
      final prev = creds();
      final j = tokenResponse()..remove('refresh_token');
      final c = ChatGptCredentials.fromTokenResponse(j, previous: prev);
      expect(c.refreshToken, prev.refreshToken);
    });

    test('encode/decode round trip; non-blob keys decode to null', () {
      final c = creds();
      final enc = c.encode();
      expect(enc, startsWith(kChatGptCredentialPrefix));
      final back = ChatGptCredentials.decode(enc)!;
      expect(back.accessToken, c.accessToken);
      expect(back.refreshToken, c.refreshToken);
      expect(back.accountId, c.accountId);
      expect(back.expiresAtMs, c.expiresAtMs);
      expect(ChatGptCredentials.decode('sk-abc'), isNull);
      expect(ChatGptCredentials.decode('$kChatGptCredentialPrefix{bad'),
          isNull);
    });

    test('expiring-soon window', () {
      final now = DateTime.fromMillisecondsSinceEpoch(10 * 60 * 1000);
      expect(creds(expiresAtMs: now.millisecondsSinceEpoch + 60000)
          .isExpiringSoon(now), isTrue);
      expect(creds(expiresAtMs: now.millisecondsSinceEpoch + 3600000)
          .isExpiringSoon(now), isFalse);
    });

    test('format string round-trips and tokens never ride key-sync', () async {
      expect(apiFormatFromString(apiFormatToString(ApiFormat.chatgpt)),
          ApiFormat.chatgpt);
      final p = ApiProvider(
        id: 'g1',
        name: 'ChatGPT',
        apiKey: creds().encode(),
        format: ApiFormat.chatgpt,
      );
      expect(p.toJson()['format'], 'chatgpt');
      expect(p.toJson().containsKey('apiKey'), isFalse);
      expect(ApiProvider.fromJson(p.toJson()).format, ApiFormat.chatgpt);
    });
  });

  group('buildChatGptResponsesBody', () {
    test('keeps every system turn, in order, as developer messages', () {
      final body = buildChatGptResponsesBody(
        model: 'gpt-x',
        messages: [
          ChatTurn('system', 'You are Ren. Card + persona + lore.'),
          ChatTurn('assistant', 'Hey there.'),
          ChatTurn('user', 'Hi!'),
          ChatTurn('system', 'Post-history: stay in character.'),
        ],
      );
      final input = body['input'] as List;
      expect(input.map((i) => i['role']).toList(),
          ['developer', 'assistant', 'user', 'developer']);
      expect(input[0]['content'][0],
          {'type': 'input_text', 'text': 'You are Ren. Card + persona + lore.'});
      expect(input[1]['content'][0]['type'], 'output_text');
      expect(body.containsKey('instructions'), isFalse);
      expect(body['store'], false);
      expect(body['stream'], true);
      expect(body['model'], 'gpt-x');
    });

    test('instructions mode moves only the LEADING system block', () {
      final body = buildChatGptResponsesBody(
        model: 'gpt-x',
        systemAsInstructions: true,
        messages: [
          ChatTurn('system', 'A'),
          ChatTurn('system', 'B'),
          ChatTurn('user', 'Hi'),
          ChatTurn('system', 'late'),
        ],
      );
      expect(body['instructions'], 'A\n\nB');
      final input = body['input'] as List;
      expect(input.map((i) => i['role']).toList(), ['user', 'user']);
      expect(input[1]['content'][0]['text'], 'late');
    });

    test('images become input_image parts', () {
      final body = buildChatGptResponsesBody(model: 'm', messages: [
        ChatTurn('user', 'look',
            imageDataUrls: ['data:image/png;base64,AAAA']),
      ]);
      final parts = (body['input'] as List).single['content'] as List;
      expect(parts[0], {'type': 'input_text', 'text': 'look'});
      expect(parts[1],
          {'type': 'input_image', 'image_url': 'data:image/png;base64,AAAA'});
    });

    test('drops samplers, maps effort / verbosity / response_format', () {
      final body = buildChatGptResponsesBody(
        model: 'm',
        messages: [ChatTurn('user', 'x')],
        extraParams: {
          'temperature': 0.9,
          'max_tokens': 500,
          'top_p': 0.5,
          'reasoning_effort': 'low',
          'verbosity': 'low',
          'service_tier': 'flex',
        },
        extraBody: {
          'response_format': {'type': 'json_object'},
        },
      );
      for (final k in ['temperature', 'max_tokens', 'top_p',
          'reasoning_effort', 'verbosity', 'response_format']) {
        expect(body.containsKey(k), isFalse, reason: k);
      }
      expect(body['reasoning'], {'summary': 'auto', 'effort': 'low'});
      expect(body['text'], {
        'verbosity': 'low',
        'format': {'type': 'json_object'},
      });
      expect(body['service_tier'], 'flex'); // unknown extras pass through
    });

    test('"none" effort is clamped to the lowest real level', () {
      final body = buildChatGptResponsesBody(
        model: 'm',
        messages: [ChatTurn('user', 'x')],
        extraParams: {
          'reasoning': {'effort': 'none'},
        },
      );
      expect(body['reasoning']['effort'], 'low');
    });

    test('system-only call gets a user turn', () {
      final body = buildChatGptResponsesBody(
          model: 'm', messages: [ChatTurn('system', 'Summarise.')]);
      expect((body['input'] as List).single['role'], 'user');
    });

    test('minimal retry body strips extras', () {
      final b = minimalChatGptRetryBody({
        'model': 'm',
        'input': [],
        'text': {'verbosity': 'low'},
        'reasoning': {'effort': 'high'},
        'foo': 1,
        'store': false,
        'stream': true,
      });
      expect(b.keys.toSet(), {'model', 'input', 'store', 'stream'});
    });
  });

  group('SSE events', () {
    test('text, reasoning, completed, incomplete, failed, error', () {
      expect(
          parseChatGptStreamEvent(
              {'type': 'response.output_text.delta', 'delta': 'Hi'}).text,
          'Hi');
      expect(
          parseChatGptStreamEvent({
            'type': 'response.reasoning_summary_text.delta',
            'delta': 'hmm'
          }).kind,
          'reasoning');
      final done = parseChatGptStreamEvent(
          {'type': 'response.completed', 'response': {}});
      expect(done.kind, 'done');
      expect(done.finishReason, 'stop');
      expect(
          parseChatGptStreamEvent({
            'type': 'response.incomplete',
            'response': {
              'incomplete_details': {'reason': 'max_output_tokens'}
            }
          }).finishReason,
          'length');
      final failed = parseChatGptStreamEvent({
        'type': 'response.failed',
        'response': {
          'error': {'message': 'boom'}
        }
      });
      expect(failed.kind, 'error');
      expect(failed.text, 'boom');
      expect(
          parseChatGptStreamEvent({'type': 'error', 'message': 'bad'}).text,
          'bad');
      expect(parseChatGptStreamEvent({'type': 'response.created'}).kind,
          'ignore');
    });

    test('final response text fallback', () {
      expect(
        chatGptTextFromResponse({
          'output': [
            {'type': 'reasoning'},
            {
              'type': 'message',
              'content': [
                {'type': 'output_text', 'text': 'Hello '},
                {'type': 'output_text', 'text': 'world'},
              ],
            },
          ],
        }),
        'Hello world',
      );
    });

    test('usage-limit errors are friendly', () {
      final msg = chatGptHttpErrorMessage(
        429,
        jsonEncode({
          'error': {
            'type': 'usage_limit_reached',
            'message': 'The usage limit has been reached',
            'plan_type': 'plus',
            'resets_in_seconds': 7380,
          }
        }),
      );
      expect(msg, contains('usage limit'));
      expect(msg, contains('plus'));
      expect(msg, contains('2h 3m'));
    });
  });

  group('StopSequenceFilter', () {
    test('passes through when there are no stops', () {
      final f = StopSequenceFilter(null);
      expect(f.add('abc'), 'abc');
      expect(f.flush(), '');
    });

    test('catches a stop sequence split across chunks', () {
      final f = StopSequenceFilter(['<<BLOCK_END>>']);
      final out = StringBuffer()
        ..write(f.add('Hello wor'))
        ..write(f.add('ld <<BLO'))
        ..write(f.add('CK_END>> trailing junk'));
      expect(f.stopped, isTrue);
      out.write(f.flush());
      expect(out.toString(), 'Hello world ');
    });

    test('releases held-back tail at end of stream', () {
      final f = StopSequenceFilter(['STOP']);
      final out = StringBuffer()
        ..write(f.add('abc'))
        ..write(f.add('ST'));
      out.write(f.flush());
      expect(out.toString(), 'abcST');
      expect(f.stopped, isFalse);
    });
  });

  test('model catalog parsing hides hidden models and sorts by priority', () {
    final models = parseChatGptModelCatalog({
      'models': [
        {'slug': 'b', 'priority': 2, 'visibility': 'list', 'context_window': 1},
        {'slug': 'hidden', 'priority': 0, 'visibility': 'hide'},
        {
          'slug': 'a',
          'display_name': 'A',
          'priority': 1,
          'visibility': 'list',
          'context_window': 500000,
          'supported_reasoning_levels': [
            {'effort': 'low'},
            {'effort': 'high'},
          ],
        },
      ],
    });
    expect(models.map((m) => m.slug).toList(), ['a', 'b']);
    expect(models.first.contextWindow, 500000);
    expect(models.first.reasoningEfforts, ['low', 'high']);
  });

  group('end-to-end against a fake Codex backend', () {
    late HttpServer server;
    late List<Map<String, dynamic>> bodies;
    late List<HttpHeaders> headers;
    late List<Map<String, String>> tokenCalls;
    late int backendCalls;
    // (status, sseBody) per call index.
    late FutureOr<(int, String)> Function(int index) backend;

    String sse(List<Map<String, dynamic>> events) => events
        .map((e) => 'event: ${e['type']}\ndata: ${jsonEncode(e)}\n\n')
        .join();

    final happy = [
      {'type': 'response.created', 'response': {}},
      {'type': 'response.reasoning_summary_text.delta', 'delta': 'Thinking'},
      {'type': 'response.output_text.delta', 'delta': 'Hello'},
      {'type': 'response.output_text.delta', 'delta': ', Kat!'},
      {'type': 'response.completed', 'response': {}},
    ];

    setUp(() async {
      bodies = [];
      headers = [];
      tokenCalls = [];
      backendCalls = 0;
      backend = (_) => (200, sse(happy));
      server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      server.listen((req) async {
        final raw = await utf8.decoder.bind(req).join();
        if (req.uri.path == '/oauth/token') {
          final isForm = (req.headers.contentType?.mimeType ?? '') ==
              'application/x-www-form-urlencoded';
          final Map<String, dynamic> j = isForm
              ? Uri.splitQueryString(raw)
              : jsonDecode(raw) as Map<String, dynamic>;
          tokenCalls.add(j.map((k, v) => MapEntry(k, '$v')));
          await Future<void>.delayed(const Duration(milliseconds: 30));
          req.response.headers.contentType = ContentType.json;
          req.response.write(jsonEncode(tokenResponse(refresh: 'ref-2')));
          await req.response.close();
          return;
        }
        bodies.add(jsonDecode(raw) as Map<String, dynamic>);
        headers.add(req.headers);
        final (status, out) = await backend(backendCalls++);
        req.response.statusCode = status;
        req.response.headers.set('content-type',
            status >= 400 ? 'application/json' : 'text/event-stream');
        req.response.write(out);
        await req.response.close();
      });
      chatGptTokenUrlOverride =
          'http://127.0.0.1:${server.port}/oauth/token';
    });

    tearDown(() async {
      await server.close(force: true);
    });

    ApiProvider provider([ChatGptCredentials? c]) => ApiProvider(
          id: 'gpt1',
          name: 'ChatGPT',
          baseUrl: 'http://127.0.0.1:${server.port}/backend-api/codex',
          apiKey: (c ?? creds()).encode(),
          model: 'gpt-test',
          format: ApiFormat.chatgpt,
        );

    test('streams text + reasoning with Codex headers and body', () async {
      final out = await streamChatCompletion(
        provider: provider(),
        settings: ModelSettings(),
        messages: [
          ChatTurn('system', 'You are Ren.'),
          ChatTurn('user', 'hi'),
        ],
      ).join();
      expect(out, startsWith('<think>Thinking</think>Hello, Kat!'));
      expect(out, contains('${pyreFinishSentinelOpen}stop'));
      final h = headers.single;
      expect(h.value('authorization'), 'Bearer access-token-abc');
      expect(h.value('chatgpt-account-id'), 'acct-123');
      expect(h.value('originator'), kCodexOriginator);
      expect(h.value('openai-beta'), 'responses=experimental');
      final b = bodies.single;
      expect(b['model'], 'gpt-test');
      expect((b['input'] as List).first['role'], 'developer');
      expect(b['prompt_cache_key'], startsWith('pyre-'));
    });

    test('completeChat returns clean text', () async {
      final text = await completeChat(
        provider: provider(),
        settings: ModelSettings(),
        messages: [ChatTurn('user', 'hi')],
      );
      expect(text, 'Hello, Kat!');
    });

    test('client-side stop sequence cuts the stream', () async {
      backend = (_) => (
            200,
            sse([
              {'type': 'response.output_text.delta', 'delta': 'Block one'},
              {'type': 'response.output_text.delta', 'delta': '<<BLOCK_'},
              {'type': 'response.output_text.delta', 'delta': 'END>>more'},
              {'type': 'response.completed', 'response': {}},
            ])
          );
      final text = await completeChat(
        provider: provider(),
        settings: ModelSettings(),
        messages: [ChatTurn('user', 'go')],
        stop: ['<<BLOCK_END>>'],
      );
      expect(text, 'Block one');
    });

    test('401 → refresh → retry, and the new tokens are kept', () async {
      backend = (i) => i == 0
          ? (401, '{"error":{"message":"token expired"}}')
          : (200, sse(happy));
      final p = provider();
      final text = await completeChat(
        provider: p,
        settings: ModelSettings(),
        messages: [ChatTurn('user', 'hi')],
      );
      expect(text, 'Hello, Kat!');
      expect(tokenCalls.single['grant_type'], 'refresh_token');
      expect(tokenCalls.single['refresh_token'], 'refresh-token-xyz');
      expect(ChatGptCredentials.decode(p.apiKey)!.refreshToken, 'ref-2');
      expect(headers[1].value('authorization'), isNot(contains('access-token-abc')));
    });

    test('expired token refreshes once even with concurrent callers', () async {
      final p = provider(creds(expiresAtMs: 0));
      final changed = <String>[];
      ChatGptAuth.onCredentialsChanged = (k, _) => changed.add(k);
      final results = await Future.wait([
        ChatGptAuth.ensureFresh(p),
        ChatGptAuth.ensureFresh(p),
        ChatGptAuth.ensureFresh(p),
      ]);
      expect(tokenCalls.length, 1);
      expect(results.map((c) => c.refreshToken).toSet(), {'ref-2'});
      expect(changed, ['acct-123']);
    });

    test('backend demanding instructions → retried in instructions mode',
        () async {
      backend = (i) => i == 0
          ? (400, '{"error":{"message":"Instructions are required"}}')
          : (200, sse(happy));
      final text = await completeChat(
        provider: provider(),
        settings: ModelSettings(),
        messages: [ChatTurn('system', 'Card'), ChatTurn('user', 'hi')],
      );
      expect(text, 'Hello, Kat!');
      expect(bodies[1]['instructions'], 'Card');
    });

    test('usage limit surfaces a friendly ChatApiError, no retry', () async {
      backend = (_) => (
            429,
            jsonEncode({
              'error': {
                'type': 'usage_limit_reached',
                'resets_in_seconds': 600
              }
            })
          );
      await expectLater(
        completeChat(
          provider: provider(),
          settings: ModelSettings(),
          messages: [ChatTurn('user', 'hi')],
        ),
        throwsA(isA<ChatApiError>()
            .having((e) => e.message, 'message', contains('usage limit'))
            .having((e) => e.statusCode, 'status', 429)),
      );
      expect(backendCalls, 1);
    });

    test('loopback sign-in catches the redirect and exchanges the code',
        () async {
      final session = await ChatGptLoginSession.start(port: 0);
      expect(session.listening, isTrue);
      final cb = Uri.parse('http://127.0.0.1:${session.port}/auth/callback')
          .replace(queryParameters: {'code': 'the-code', 'state': session.state});
      final resp = await http.get(cb);
      expect(resp.statusCode, 200);
      // The listener only CATCHES the code; nothing is exchanged while the
      // app may still be backgrounded behind the browser.
      expect(await session.code, 'the-code');
      expect(tokenCalls, isEmpty);
      expect(session.isComplete, isFalse);
      final got = await session.finish(await session.code);
      expect(identical(await session.result, got), isTrue);
      expect(got.accountId, 'acct-123');
      expect(tokenCalls.single['grant_type'], 'authorization_code');
      expect(tokenCalls.single['code_verifier'], session.pkce.verifier);
      expect(tokenCalls.single['code'], 'the-code');
      await session.cancel();
    });

    test('a dropped connection during the exchange is retried', () async {
      // First token call: the server slams the socket shut (like Android
      // aborting a backgrounded app's connection). Second call succeeds.
      final flaky = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      var calls = 0;
      flaky.listen((req) async {
        calls++;
        if (calls == 1) {
          await req.response.detachSocket().then((s) => s.destroy());
          return;
        }
        await utf8.decoder.bind(req).join();
        req.response.headers.contentType = ContentType.json;
        req.response.write(jsonEncode(tokenResponse()));
        await req.response.close();
      });
      chatGptTokenUrlOverride = 'http://127.0.0.1:${flaky.port}/oauth/token';
      final session = await ChatGptLoginSession.start(port: 0);
      final got = await session.finish('code-1',
          backoff: const Duration(milliseconds: 10));
      expect(got.accountId, 'acct-123');
      expect(calls, 2);
      await session.cancel();
      await flaky.close(force: true);
    });
  });
}
