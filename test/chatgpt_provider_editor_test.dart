// Smoke test for the ChatGPT-subscription branch of the provider editor:
// the list row shows the account, and the edit dialog swaps the URL / key
// fields for the account card + reasoning-effort picker without layout errors.

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:provider/provider.dart';

import 'package:pyre/models/models.dart';
import 'package:pyre/screens/api_connections_screen.dart';
import 'package:pyre/services/chatgpt_oauth.dart';
import 'package:pyre/services/store_backend.dart';
import 'package:pyre/state/app_store.dart';

class _NoopBackend implements StoreBackend {
  @override
  Future<Map<String, dynamic>?> load() async => null;
  @override
  Future<void> save(Map<String, dynamic> blob) async {}
  @override
  Future<void> clear() async {}
}

void main() {
  Future<AppStore> pumpScreen(WidgetTester tester, {required bool android}) async {
    // Phone-sized viewport — the dialog has to fit a real handset.
    tester.view.physicalSize = const Size(1080, 2340);
    tester.view.devicePixelRatio = 2.75;
    addTearDown(() {
      tester.view.resetPhysicalSize();
      tester.view.resetDevicePixelRatio();
    });
    debugDefaultTargetPlatformOverride =
        android ? TargetPlatform.android : TargetPlatform.linux;
    final store = AppStore(storage: _NoopBackend());
    final p = store.addProvider(
      name: 'ChatGPT Plus',
      baseUrl: kChatGptCodexBaseUrl,
      model: 'gpt-5.5',
    );
    p
      ..format = ApiFormat.chatgpt
      ..extraParams = {'reasoning_effort': 'low'}
      ..apiKey = const ChatGptCredentials(
        accessToken: 'a',
        refreshToken: 'r',
        accountId: 'acct',
        expiresAtMs: 4102444800000,
        obtainedAtMs: 1,
        email: 'kat@example.com',
        planType: 'plus',
      ).encode();
    await tester.pumpWidget(ChangeNotifierProvider<AppStore>.value(
      value: store,
      child: const MaterialApp(home: ApiConnectionsScreen()),
    ));
    await tester.pump();
    return store;
  }

  testWidgets('list row + editor render the ChatGPT account (Android)',
      (tester) async {
    await pumpScreen(tester, android: true);
    expect(find.textContaining('ChatGPT · kat@example.com · Plus'),
        findsOneWidget);

    await tester.tap(find.byIcon(Icons.more_vert));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Edit'));
    await tester.pumpAndSettle();

    expect(find.text('CHATGPT SUBSCRIPTION'), findsOneWidget);
    expect(find.text('kat@example.com · Plus'), findsOneWidget);
    expect(find.text('Sign in again'), findsOneWidget);
    expect(find.text('Sign out'), findsOneWidget);
    expect(find.text('Reasoning effort'), findsOneWidget);
    // URL + key fields and the format switch are hidden for ChatGPT.
    expect(find.widgetWithText(TextField, 'Base URL'), findsNothing);
    expect(find.widgetWithText(TextField, 'API key'), findsNothing);
    expect(find.text('WHERE IT RUNS'), findsNothing);
    expect(tester.takeException(), isNull);

    // "Use an API key instead" flips back to the normal editor.
    await tester.tap(find.text('Use an API key instead'));
    await tester.pumpAndSettle();
    expect(find.text('WHERE IT RUNS'), findsOneWidget);
    expect(find.text('Sign in with ChatGPT (Plus / Pro)'), findsOneWidget);
    expect(tester.takeException(), isNull);
    await tester.pump(const Duration(seconds: 2)); // drain store save debounce
    debugDefaultTargetPlatformOverride = null;
  });

  testWidgets('no ChatGPT sign-in entry outside Android', (tester) async {
    await pumpScreen(tester, android: false);
    await tester.tap(find.byIcon(Icons.add).first);
    await tester.pumpAndSettle();
    expect(find.text('Sign in with ChatGPT (Plus / Pro)'), findsNothing);
    expect(tester.takeException(), isNull);
    await tester.pump(const Duration(seconds: 2)); // drain store save debounce
    debugDefaultTargetPlatformOverride = null;
  });
}
