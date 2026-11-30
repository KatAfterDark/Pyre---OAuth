// "Sign in with ChatGPT" flow UI (Android). Opens the system browser on the
// OpenAI sign-in page, keeps Pyre alive in the background while the browser
// is in front, and catches the redirect on the loopback listener. If Android
// froze Pyre anyway (or the port was busy) the browser shows a "can't reach
// localhost" page — the user copies that page's address and pastes it here.

import 'dart:async';

import 'package:flutter/foundation.dart' show defaultTargetPlatform, kIsWeb;
import 'package:flutter/material.dart';
import 'package:flutter/services.dart' show Clipboard, ClipboardData;
import 'package:url_launcher/url_launcher.dart';

import '../services/chatgpt_oauth.dart';
import '../services/generation_keepalive.dart';
import '../theme.dart';

/// ChatGPT sign-in is offered on the Android build only (the mobile version).
bool get chatGptSignInSupported =>
    !kIsWeb && defaultTargetPlatform == TargetPlatform.android;

/// Run the whole sign-in. Returns the new credentials, or null if the user
/// cancelled. Errors are shown inside the dialog, never thrown.
Future<ChatGptCredentials?> runChatGptSignIn(BuildContext context) async {
  final ChatGptLoginSession session;
  try {
    session = await ChatGptLoginSession.start();
  } catch (e) {
    if (context.mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Couldn\'t start ChatGPT sign-in: $e')),
      );
    }
    return null;
  }
  // Foreground-service keep-alive while the browser covers Pyre: Android 14+
  // freezes cached background apps within seconds, which would stall the
  // loopback listener mid-sign-in. Paired stop() below.
  var keepAlive = true;
  unawaited(GenerationKeepAlive.start(heavy: true));
  void releaseKeepAlive() {
    if (!keepAlive) return;
    keepAlive = false;
    unawaited(GenerationKeepAlive.stop(heavy: true));
  }

  try {
    final launched = await _openBrowser(session.authorizeUrl);
    if (!context.mounted) {
      await session.cancel();
      return null;
    }
    final creds = await showDialog<ChatGptCredentials>(
      context: context,
      barrierDismissible: false,
      builder: (_) =>
          _ChatGptSignInDialog(session: session, launched: launched),
    );
    if (creds == null) await session.cancel();
    return creds;
  } finally {
    releaseKeepAlive();
  }
}

Future<bool> _openBrowser(Uri url) async {
  try {
    return await launchUrl(url, mode: LaunchMode.externalApplication);
  } catch (_) {
    return false;
  }
}

class _ChatGptSignInDialog extends StatefulWidget {
  final ChatGptLoginSession session;
  final bool launched;
  const _ChatGptSignInDialog({required this.session, required this.launched});

  @override
  State<_ChatGptSignInDialog> createState() => _ChatGptSignInDialogState();
}

class _ChatGptSignInDialogState extends State<_ChatGptSignInDialog> {
  final _pasteCtl = TextEditingController();
  bool _busy = false;
  bool _showPaste = false;
  String? _error;

  /// Code caught by the loopback listener, waiting to be exchanged.
  String? _caughtCode;
  bool _finishing = false;

  @override
  void initState() {
    super.initState();
    _showPaste = !widget.session.listening || !widget.launched;
    widget.session.result.then(
      (creds) {
        if (mounted) Navigator.of(context).pop(creds);
      },
      onError: (Object e) {
        // Cancellation completes with an error too; only surface real ones.
        if (mounted &&
            !(e is ChatGptAuthException && e.message == 'Sign-in cancelled.')) {
          setState(() => _error = e.toString());
        }
      },
    );
    widget.session.code.then((c) {
      if (!mounted) return;
      setState(() => _caughtCode = c);
      _finishCaught();
    });
  }

  /// Resolve once Pyre is the foreground app. Android cuts network sockets of
  /// background apps, so the token exchange must wait for the user to switch
  /// back from the browser.
  Future<void> _waitUntilResumed() async {
    if (WidgetsBinding.instance.lifecycleState == AppLifecycleState.resumed) {
      return;
    }
    final resumed = Completer<void>();
    final listener = AppLifecycleListener(onResume: () {
      if (!resumed.isCompleted) resumed.complete();
    });
    try {
      await resumed.future;
    } finally {
      listener.dispose();
    }
    // Give connectivity a beat to come back after the app wakes up.
    await Future<void>.delayed(const Duration(milliseconds: 600));
  }

  Future<void> _finishCaught() async {
    final c = _caughtCode;
    if (c == null || _finishing) return;
    setState(() {
      _finishing = true;
      _error = null;
    });
    try {
      await _waitUntilResumed();
      if (!mounted) return;
      await widget.session.finish(c);
      // result.then() pops the dialog.
    } catch (e) {
      if (mounted) setState(() => _error = e.toString());
    } finally {
      if (mounted) setState(() => _finishing = false);
    }
  }

  @override
  void dispose() {
    _pasteCtl.dispose();
    super.dispose();
  }

  Future<void> _submitPaste() async {
    final text = _pasteCtl.text.trim();
    if (text.isEmpty) {
      setState(() => _error = 'Paste the address from the browser first.');
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await widget.session.completeWithPasted(text);
      // result.then() pops the dialog.
    } catch (e) {
      if (mounted) setState(() => _error = e.toString());
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _pasteFromClipboard() async {
    try {
      final data = await Clipboard.getData(Clipboard.kTextPlain);
      final t = data?.text?.trim() ?? '';
      if (t.isNotEmpty) setState(() => _pasteCtl.text = t);
    } catch (_) {}
  }

  @override
  Widget build(BuildContext context) {
    final small = TextStyle(
      color: EmberColors.textMid,
      fontSize: 12,
      height: 1.45,
    );
    return AlertDialog(
      backgroundColor: EmberColors.bgPanel,
      title: const Text('Sign in with ChatGPT'),
      content: SizedBox(
        width: 380,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  SizedBox(
                    width: 18,
                    height: 18,
                    child: CircularProgressIndicator(
                      strokeWidth: 2,
                      color: EmberColors.primary,
                    ),
                  ),
                  const SizedBox(width: 12),
                  Expanded(
                    child: Text(
                      _caughtCode != null
                          ? (_finishing
                                ? 'Got it! Finishing the sign-in…'
                                : 'Got your sign-in. Tap "Try again" to finish.')
                          : widget.session.listening
                          ? 'Finish signing in in your browser — Pyre picks it '
                                'up automatically when you\'re done.'
                          : 'Finish signing in in your browser, then paste the '
                                'final address below.',
                      style: TextStyle(
                        color: EmberColors.textHigh,
                        fontSize: 13,
                      ),
                    ),
                  ),
                ],
              ),
              if (!widget.launched) ...[
                const SizedBox(height: 10),
                Text(
                  'Couldn\'t open a browser automatically. Tap "Copy link" and '
                  'open it in your browser.',
                  style: small.copyWith(color: EmberColors.danger),
                ),
              ],
              if (widget.session.listenError != null) ...[
                const SizedBox(height: 10),
                Text(
                  widget.session.listenError!,
                  style: small.copyWith(color: EmberColors.textDim),
                ),
              ],
              const SizedBox(height: 12),
              Wrap(
                spacing: 8,
                runSpacing: 4,
                children: [
                  OutlinedButton.icon(
                    icon: const Icon(Icons.open_in_browser, size: 16),
                    label: const Text('Open again'),
                    onPressed: () => _openBrowser(widget.session.authorizeUrl),
                  ),
                  OutlinedButton.icon(
                    icon: const Icon(Icons.link, size: 16),
                    label: const Text('Copy link'),
                    onPressed: () async {
                      await Clipboard.setData(
                        ClipboardData(
                          text: widget.session.authorizeUrl.toString(),
                        ),
                      );
                      if (context.mounted) {
                        ScaffoldMessenger.of(context).showSnackBar(
                          const SnackBar(content: Text('Sign-in link copied.')),
                        );
                      }
                    },
                  ),
                ],
              ),
              const SizedBox(height: 8),
              InkWell(
                onTap: () => setState(() => _showPaste = !_showPaste),
                child: Padding(
                  padding: const EdgeInsets.symmetric(vertical: 6),
                  child: Row(
                    children: [
                      Icon(
                        _showPaste ? Icons.expand_less : Icons.expand_more,
                        size: 18,
                        color: EmberColors.textMid,
                      ),
                      const SizedBox(width: 4),
                      Expanded(
                        child: Text(
                          'Browser ended on a "can\'t reach this page" screen?',
                          style: TextStyle(
                            color: EmberColors.textMid,
                            fontSize: 12,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
              ),
              if (_showPaste) ...[
                Text(
                  'That\'s fine — the sign-in still worked. Copy the whole '
                  'address from the browser\'s address bar (it starts with '
                  'http://localhost:1455/auth/callback?code=…) and paste it '
                  'here. Codes expire after a few minutes.',
                  style: small,
                ),
                const SizedBox(height: 8),
                TextField(
                  controller: _pasteCtl,
                  minLines: 1,
                  maxLines: 4,
                  style: const TextStyle(fontSize: 12, fontFamily: 'monospace'),
                  decoration: InputDecoration(
                    labelText: 'Redirect address',
                    hintText: 'http://localhost:1455/auth/callback?code=…',
                    suffixIcon: IconButton(
                      tooltip: 'Paste',
                      icon: const Icon(Icons.content_paste, size: 18),
                      onPressed: _pasteFromClipboard,
                    ),
                  ),
                  onSubmitted: (_) => _submitPaste(),
                ),
                const SizedBox(height: 8),
                Align(
                  alignment: Alignment.centerRight,
                  child: ElevatedButton(
                    onPressed: _busy ? null : _submitPaste,
                    child: _busy
                        ? const SizedBox(
                            width: 16,
                            height: 16,
                            child: CircularProgressIndicator(strokeWidth: 2),
                          )
                        : const Text('Finish sign-in'),
                  ),
                ),
              ],
              if (_error != null) ...[
                const SizedBox(height: 8),
                Text(_error!, style: small.copyWith(color: EmberColors.danger)),
                if (_caughtCode != null && !_finishing) ...[
                  const SizedBox(height: 8),
                  Align(
                    alignment: Alignment.centerRight,
                    child: ElevatedButton.icon(
                      icon: const Icon(Icons.refresh, size: 16),
                      label: const Text('Try again'),
                      onPressed: _finishCaught,
                    ),
                  ),
                  Text(
                    'If it keeps failing, the code may have expired — tap '
                    '"Open again" to sign in once more.',
                    style: small,
                  ),
                ],
              ],
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
      ],
    );
  }
}
