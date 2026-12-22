import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/core/api/channels/upp_android_channel.dart';
import 'package:fl_clash/models/models.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  final sampleManifestJson = <String, dynamic>{
    'api_version': 1,
    'protocol_type': 'morphstream',
    'display_name': 'MorphStream',
    'uri_scheme': 'morph',
    'capabilities': ['tcp', 'udp', 'multiplex', 'reload', 'upstream_proxy'],
    'fields': [
      {
        'key': 'psk',
        'label': 'Pre-Shared Key (PSK)',
        'field_type': 'secret',
        'required': true,
      },
      {
        'key': 'servername',
        'label': 'TLS Server Name (SNI)',
        'field_type': 'string',
        'required': false,
      },
      {
        'key': 'pool_size',
        'label': 'HTTP/2 Pool Size',
        'field_type': 'int',
        'required': false,
        'default': 4,
      },
      {
        'key': 'tls_enabled',
        'label': 'Enable TLS 1.3',
        'field_type': 'bool',
        'required': false,
        'default': true,
      },
    ],
  };

  tearDown(() {
    UppSchemeCache.replaceAll(const []);
    UppPluginScanner.resetAndroidCacheForTest();
  });

  test('parses valid UPP v1 manifest and populates defaults', () {
    final manifest = UppManifest.fromJson(sampleManifestJson);
    expect(manifest.protocolType, 'morphstream');
    expect(manifest.displayName, 'MorphStream');
    expect(manifest.uriScheme, 'morph');
    expect(manifest.fields.length, 4);

    final def = manifest.buildDefaultDefinition(
      name: 'Edge-DE',
      server: '198.51.100.42',
      port: 443,
    );
    expect(def['type'], 'morphstream');
    expect(def['pool_size'], 4);
    expect(def['tls_enabled'], true);
    expect(def['udp'], true);
  });

  test('rejects reserved built-in protocol types and schemes', () {
    expect(
      () => UppManifest.fromJson({
        ...sampleManifestJson,
        'protocol_type': 'socks5',
      }),
      throwsFormatException,
    );
    expect(
      () => UppManifest.fromJson({
        ...sampleManifestJson,
        'uri_scheme': 'vless',
      }),
      throwsFormatException,
    );
    expect(
      () => UppManifest.fromJson({...sampleManifestJson, 'api_version': 99}),
      throwsFormatException,
    );
  });

  test('UppSchemeCache integrates with isShareLink and CustomProxy', () {
    final manifest = UppManifest.fromJson(sampleManifestJson);
    UppSchemeCache.replaceAll([
      UppPluginInfo(
        exePath: 'plugins/morph-client.exe',
        exeName: 'morph-client.exe',
        manifest: manifest,
      ),
    ]);

    expect('morph://secret@1.2.3.4:443#Node'.isShareLink, isTrue);
    expect('unknownproto://abc@1.2.3.4:443#Node'.isShareLink, isFalse);

    const base = CustomProxy(
      id: -1,
      definition: {'name': 'MyNode', 'type': 'ss', 'server': '1.2.3.4', 'port': 443},
    );
    final switched = base.withType('morphstream');
    expect(switched.type, 'morphstream');
    expect(switched.name, 'MyNode');
    expect(switched.server, '1.2.3.4');
    expect(switched.port, 443);
    expect(switched.definition['pool_size'], 4);
    expect(switched.requiredKeys, containsAll(['server', 'port', 'psk']));
  });

  test('filters Android nativeLibraryDir libupp_*.so candidates cleanly', () {
    expect(
      UppPluginScanner.isAndroidUppPluginFileName('libupp_morph_client.so'),
      isTrue,
    );
    expect(
      UppPluginScanner.isAndroidUppPluginFileName('libupp_flclash_bridge.so'),
      isFalse,
    );
    expect(
      UppPluginScanner.isAndroidUppPluginFileName('libconcord.so'),
      isFalse,
    );
    expect(
      UppPluginScanner.isAndroidUppPluginFileName('libflutter.so'),
      isFalse,
    );
  });

  test('parseAndroidNativeLibDirFromMaps skips .apk! mmap entries', () {
    const maps = '''
7000-8000 r-xp 00010000 fd:01 11 /data/app/~~abc==/com.follow.clash.dev-def==/base.apk!/lib/arm64-v8a/libflutter.so
8000-9000 r-xp 00000000 fd:01 22 /data/app/~~abc==/com.follow.clash.dev-def==/lib/arm64/libconcord.so
''';
    expect(
      UppPluginScanner.parseAndroidNativeLibDirFromMaps(maps),
      '/data/app/~~abc==/com.follow.clash.dev-def==/lib/arm64',
    );
  });

  test('discoverAll uses androidLayoutProvider even when dir listing is absent', () async {
    final tempDir = await Directory.systemTemp.createTemp('upp_android_layout_');
    addTearDown(() => tempDir.delete(recursive: true));

    final pluginFile = File('${tempDir.path}/libupp_morph_client.so');
    await pluginFile.writeAsBytes(const [0x7f, 0x45, 0x4c, 0x46]);

    final manifest = UppManifest.fromJson(sampleManifestJson);
    UppPluginScanner.androidLayoutProvider = () async => AndroidUppLayout(
      nativeLibDir: '${tempDir.path}/nonexistent_selinux_dir',
      apkPaths: const ['/data/app/base.apk'],
      bridgePath: '${tempDir.path}/libupp_flclash_bridge.so',
      pluginPaths: [pluginFile.path],
      tempDir: tempDir.path,
    );
    UppPluginScanner.pluginProber = (path) async => UppPluginInfo(
      exePath: path,
      exeName: 'libupp_morph_client.so',
      manifest: manifest,
    );

    final found = await UppPluginScanner.discoverAll();
    expect(found.length, 1);
    expect(found.single.manifest.protocolType, 'morphstream');
    expect(UppSchemeCache.activeSchemes, contains('morph'));
  });

  test('computeConcordIpcProof matches concord-ipc/1 HMAC-SHA256 vector', () {
    const token = '0123456789abcdef0123456789abcdef';
    final nonceI = List<int>.filled(16, 0x11);
    final nonceR = List<int>.filled(16, 0x22);
    final proof = computeConcordIpcProof(token, 1, nonceI, nonceR);

    final expectedMsg = BytesBuilder()
      ..add(utf8.encode('concord-ipc/1'))
      ..addByte(1)
      ..add(nonceI)
      ..add(nonceR);
    final expected = Hmac(sha256, utf8.encode(token))
        .convert(expectedMsg.takeBytes())
        .bytes;
    expect(proof, Uint8List.fromList(expected));
  });

  test('UppAndroidBridgeStatus tracks connected and fallback diagnostics', () {
    const initial = UppAndroidBridgeStatus();
    expect(initial.phase, 'idle');
    expect(initial.daemonPort, isNull);
    expect(initial.daemonPlugins, isEmpty);
    expect(initial.lastError, isNull);
    expect(initial.stderrTail, isEmpty);

    final connected = initial.copyWith(
      phase: 'connected',
      bridgePath: '/data/app/lib/arm64/libupp_flclash_bridge.so',
      daemonPort: 41234,
      daemonPlugins: const ['morphstream'],
      stderrTail: const ['INFO ready'],
    );
    expect(connected.phase, 'connected');
    expect(connected.daemonPort, 41234);
    expect(connected.daemonPlugins, const ['morphstream']);
    expect(connected.stderrTail, const ['INFO ready']);

    final fallback = connected.copyWith(
      phase: 'fallback',
      clearDaemonPort: true,
      daemonPlugins: const [],
      lastError: 'connection refused',
    );
    expect(fallback.phase, 'fallback');
    expect(fallback.daemonPort, isNull);
    expect(fallback.daemonPlugins, isEmpty);
    expect(fallback.lastError, 'connection refused');
    expect(fallback.stderrTail, const ['INFO ready']);

    final cleared = fallback.copyWith(
      phase: 'connected',
      daemonPort: 41235,
      clearLastError: true,
    );
    expect(cleared.lastError, isNull);
    expect(cleared.daemonPort, 41235);
  });
}
