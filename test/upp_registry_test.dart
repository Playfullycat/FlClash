import 'package:fl_clash/common/common.dart';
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
  });

  test('parses valid UPP v1 manifest and populates defaults', () {
    final manifest = UppManifest.fromJson(sampleManifestJson);
    expect(manifest.protocolType, 'morphstream');
    expect(manifest.displayName, 'MorphStream');
    expect(manifest.uriScheme, 'morph');
    expect(manifest.fields.length, 4);

    final def = manifest.buildDefaultDefinition(
      name: 'Bage-DE',
      server: '185.58.159.63',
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
}
