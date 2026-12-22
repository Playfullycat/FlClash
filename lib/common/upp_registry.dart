import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:fl_clash/enum/enum.dart';
import 'package:flutter/foundation.dart';
import 'package:path/path.dart' as p;

import 'exception.dart';
import 'path.dart';
import 'print.dart';
import 'system.dart';

const int uppSupportedApiVersion = 1;
const Duration _manifestTimeout = Duration(seconds: 3);

final RegExp _safeUppIdPattern = RegExp(r'^[a-z][a-z0-9_-]*$');

const Set<String> _reservedBuiltinProtocols = {
  'socks5',
  'socks',
  'http',
  'https',
  'ss',
  'shadowsocks',
  'ssr',
  'vmess',
  'vless',
  'trojan',
  'hysteria',
  'hysteria2',
  'hy2',
  'tuic',
  'wireguard',
  'wg',
  'direct',
  'reject',
  'dns',
  'ssh',
  'snell',
  'anytls',
  'file',
};

/// Single UPP v1 protocol form field declared by `<plugin> --manifest`.
@immutable
class UppFieldSpec {
  final String key;
  final String label;
  final String fieldType;
  final bool required;
  final Object? defaultValue;

  const UppFieldSpec({
    required this.key,
    required this.label,
    required this.fieldType,
    this.required = false,
    this.defaultValue,
  });

  factory UppFieldSpec.fromJson(Map<String, dynamic> json) {
    final key = (json['key'] as String? ?? '').trim();
    if (key.isEmpty) {
      throw const FormatException('UPP field missing non-empty key');
    }
    return UppFieldSpec(
      key: key,
      label: (json['label'] as String? ?? key).trim(),
      fieldType: (json['field_type'] as String? ?? 'string').trim().toLowerCase(),
      required: json['required'] == true,
      defaultValue: json['default'],
    );
  }
}

/// Strongly-typed UPP v1 manifest returned by `<plugin> --manifest`.
@immutable
class UppManifest {
  final int apiVersion;
  final String protocolType;
  final String displayName;
  final String uriScheme;
  final List<String> capabilities;
  final List<UppFieldSpec> fields;

  const UppManifest({
    required this.apiVersion,
    required this.protocolType,
    required this.displayName,
    required this.uriScheme,
    required this.capabilities,
    required this.fields,
  });

  factory UppManifest.fromJson(Map<String, dynamic> json) {
    final version = json['api_version'];
    if (version is! int || version != uppSupportedApiVersion) {
      throw FormatException('unsupported UPP api_version: $version');
    }
    final protocolType = (json['protocol_type'] as String? ?? '')
        .trim()
        .toLowerCase();
    final displayName = (json['display_name'] as String? ?? '').trim();
    final uriScheme = (json['uri_scheme'] as String? ?? '')
        .trim()
        .toLowerCase();
    if (protocolType.isEmpty || displayName.isEmpty || uriScheme.isEmpty) {
      throw const FormatException(
        'protocol_type, display_name, and uri_scheme must be non-empty',
      );
    }
    if (!_safeUppIdPattern.hasMatch(protocolType) ||
        !_safeUppIdPattern.hasMatch(uriScheme)) {
      throw FormatException(
        'invalid identifier format: $protocolType / $uriScheme',
      );
    }
    if (_reservedBuiltinProtocols.contains(protocolType) ||
        _reservedBuiltinProtocols.contains(uriScheme)) {
      throw FormatException(
        'plugin cannot override built-in Clash protocol/scheme ($protocolType / $uriScheme)',
      );
    }
    final rawCaps = json['capabilities'] as List? ?? const [];
    final caps = [
      for (final item in rawCaps)
        if (item is String && item.trim().isNotEmpty) item.trim().toLowerCase(),
    ];
    final rawFields = json['fields'] as List? ?? const [];
    final fields = [
      for (final item in rawFields)
        if (item is Map) UppFieldSpec.fromJson(Map<String, dynamic>.from(item)),
    ];
    return UppManifest(
      apiVersion: version,
      protocolType: protocolType,
      displayName: displayName,
      uriScheme: uriScheme,
      capabilities: List.unmodifiable(caps),
      fields: List.unmodifiable(fields),
    );
  }

  Map<String, dynamic> buildDefaultDefinition({
    String name = '',
    String? server,
    int? port,
  }) {
    final def = <String, dynamic>{
      'name': name,
      'type': protocolType,
      if (server != null && server.isNotEmpty) 'server': server,
      'port': ?port,
      'udp': true,
    };
    for (final field in fields) {
      if (field.defaultValue != null) {
        def[field.key] = field.defaultValue;
      }
    }
    return def;
  }
}

/// Verified UPP v1 plugin executable discovered on disk.
@immutable
class UppPluginInfo {
  final String exePath;
  final String exeName;
  final UppManifest manifest;

  const UppPluginInfo({
    required this.exePath,
    required this.exeName,
    required this.manifest,
  });
}

/// Synchronous in-memory cache of discovered UPP v1 plugins for link validation and forms.
abstract final class UppSchemeCache {
  static List<UppPluginInfo> _plugins = const [];
  static Map<String, UppPluginInfo> _byType = const {};
  static Set<String> _schemes = const {};

  static List<UppPluginInfo> get plugins => _plugins;

  static Set<String> get activeSchemes => _schemes;

  static UppPluginInfo? byType(String protocolType) =>
      _byType[protocolType.trim().toLowerCase()];

  static void replaceAll(List<UppPluginInfo> discovered) {
    final byType = <String, UppPluginInfo>{};
    final schemes = <String>{};
    for (final plugin in discovered) {
      byType[plugin.manifest.protocolType] = plugin;
      schemes.add(plugin.manifest.uriScheme);
    }
    _plugins = List.unmodifiable(byType.values);
    _byType = Map.unmodifiable(byType);
    _schemes = Set.unmodifiable(schemes);
  }
}

/// Android native library & APK metadata resolved from `ApplicationInfo` / `ZipFile`.
@immutable
class AndroidUppLayout {
  final String nativeLibDir;
  final List<String> apkPaths;
  final String? bridgePath;
  final List<String> pluginPaths;
  final String? tempDir;

  const AndroidUppLayout({
    required this.nativeLibDir,
    this.apkPaths = const [],
    this.bridgePath,
    this.pluginPaths = const [],
    this.tempDir,
  });

  factory AndroidUppLayout.fromMap(Map<Object?, Object?> map) {
    final nativeLibDir = (map['nativeLibDir'] as String? ?? '').trim();
    final apkPaths = [
      for (final item in (map['apkPaths'] as List? ?? const []))
        if (item is String && item.trim().isNotEmpty) item.trim(),
    ];
    final rawBridge = (map['bridgePath'] as String?)?.trim();
    final bridgePath = (rawBridge != null && rawBridge.isNotEmpty)
        ? rawBridge
        : null;
    final pluginPaths = [
      for (final item in (map['pluginPaths'] as List? ?? const []))
        if (item is String && item.trim().isNotEmpty) item.trim(),
    ];
    final rawTemp = (map['tempDir'] as String?)?.trim();
    final tempDir = (rawTemp != null && rawTemp.isNotEmpty) ? rawTemp : null;
    return AndroidUppLayout(
      nativeLibDir: nativeLibDir,
      apkPaths: List.unmodifiable(apkPaths),
      bridgePath: bridgePath,
      pluginPaths: List.unmodifiable(pluginPaths),
      tempDir: tempDir,
    );
  }
}

/// Discovers, validates, installs, and removes UPP v1 protocol plugin binaries.
abstract final class UppPluginScanner {
  static String? _cachedAndroidNativeLibDir;
  static AndroidUppLayout? _cachedAndroidLayout;
  static Future<AndroidUppLayout?>? _pendingAndroidLayout;

  /// Platform hook supplied on Android to resolve `nativeLibraryDir` and bundled plugins via Java.
  static Future<AndroidUppLayout?> Function()? androidLayoutProvider;

  @visibleForTesting
  static Future<UppPluginInfo> Function(String executablePath)? pluginProber;

  @visibleForTesting
  static void resetAndroidCacheForTest() {
    _cachedAndroidNativeLibDir = null;
    _cachedAndroidLayout = null;
    _pendingAndroidLayout = null;
    androidLayoutProvider = null;
    pluginProber = null;
  }

  /// Lazily queries [androidLayoutProvider] and caches the non-null layout.
  static Future<AndroidUppLayout?> ensureAndroidLayout() async {
    final cached = _cachedAndroidLayout;
    if (cached != null) {
      return cached;
    }
    final provider = androidLayoutProvider;
    if (provider == null) {
      return null;
    }
    final inflight = _pendingAndroidLayout ??= () async {
      try {
        final resolved = await provider();
        if (resolved != null) {
          _cachedAndroidLayout = resolved;
          if (resolved.nativeLibDir.isNotEmpty) {
            _cachedAndroidNativeLibDir = resolved.nativeLibDir;
          }
        }
        return resolved;
      } catch (error) {
        commonPrint.log(
          'Failed to query Android UPP layout: $error',
          logLevel: LogLevel.warning,
        );
        return null;
      } finally {
        _pendingAndroidLayout = null;
      }
    }();
    return inflight;
  }

  /// Extracts `nativeLibraryDir` from `/proc/self/maps` text, skipping `.apk!` mmap entries.
  static String? parseAndroidNativeLibDirFromMaps(String mapsText) {
    for (final line in mapsText.split('\n')) {
      final slashIdx = line.indexOf('/');
      if (slashIdx < 0) continue;
      var mapped = line.substring(slashIdx).trim();
      if (mapped.endsWith(' (deleted)')) {
        mapped = mapped.substring(0, mapped.length - ' (deleted)'.length).trim();
      }
      if (mapped.contains('.apk!')) {
        continue;
      }
      if (mapped.endsWith('/libconcord.so') ||
          mapped.endsWith('/libflutter.so') ||
          mapped.endsWith('/libapp.so')) {
        return p.dirname(mapped);
      }
    }
    return null;
  }

  /// Resolves the Android app's extracted `nativeLibraryDir`.
  static String? resolveAndroidNativeLibDir() {
    if (!system.isAndroid) {
      return null;
    }
    if (_cachedAndroidLayout case final layout?
        when layout.nativeLibDir.isNotEmpty) {
      return layout.nativeLibDir;
    }
    if (_cachedAndroidNativeLibDir != null) {
      return _cachedAndroidNativeLibDir;
    }
    try {
      final parsed = parseAndroidNativeLibDirFromMaps(
        File('/proc/self/maps').readAsStringSync(),
      );
      if (parsed != null) {
        _cachedAndroidNativeLibDir = parsed;
        return parsed;
      }
    } catch (_) {
      // Fall through to executableDirPath fallback if /proc/self/maps is unreadable.
    }
    return null;
  }

  static String get pluginsDirPath {
    if (system.isAndroid) {
      return resolveAndroidNativeLibDir() ??
          p.join(appPath.executableDirPath, 'plugins');
    }
    return p.join(appPath.executableDirPath, 'plugins');
  }

  /// Returns whether [fileName] is a bundled Android UPP plugin binary (`libupp_*.so`),
  /// excluding the host bridge executable `libupp_flclash_bridge.so`.
  static bool isAndroidUppPluginFileName(String fileName) {
    return fileName.startsWith('libupp_') &&
        fileName.endsWith('.so') &&
        fileName != 'libupp_flclash_bridge.so';
  }

  /// Locates `libupp_flclash_bridge.so` in Android `nativeLibraryDir`, or null if absent.
  static String? resolveAndroidBridgeBinaryPath() {
    if (!system.isAndroid) {
      return null;
    }
    final cachedBridge = _cachedAndroidLayout?.bridgePath;
    if (cachedBridge != null && File(cachedBridge).existsSync()) {
      return cachedBridge;
    }
    final candidate = p.join(pluginsDirPath, 'libupp_flclash_bridge.so');
    return File(candidate).existsSync() ? candidate : null;
  }

  static Future<List<UppPluginInfo>> discoverAll({String? directoryPath}) async {
    final candidatesByPath = <String, File>{};
    final useAndroidLayout =
        directoryPath == null && (system.isAndroid || androidLayoutProvider != null);
    String dirPath;

    if (useAndroidLayout) {
      final layout = await ensureAndroidLayout();
      dirPath = (layout != null && layout.nativeLibDir.isNotEmpty)
          ? layout.nativeLibDir
          : pluginsDirPath;
      for (final path in layout?.pluginPaths ?? const <String>[]) {
        final file = File(path);
        if (await file.exists()) {
          candidatesByPath[file.path] = file;
        }
      }
      final baseline = File(p.join(dirPath, 'libupp_morph_client.so'));
      if (await baseline.exists()) {
        candidatesByPath[baseline.path] = baseline;
      }
    } else {
      dirPath = directoryPath ?? pluginsDirPath;
    }

    final dir = Directory(dirPath);
    if (await dir.exists()) {
      try {
        await for (final entity in dir.list(followLinks: false)) {
          if (entity is File && _isCandidateExecutable(entity.path)) {
            candidatesByPath[entity.path] = entity;
          }
        }
      } on FileSystemException catch (error) {
        // On Android 10+ SELinux denies opendir/readdir on apk_data_file:dir; direct stat entries remain usable.
        commonPrint.log(
          'Directory listing skipped for $dirPath: $error',
          logLevel: LogLevel.debug,
        );
      }
    }

    if (candidatesByPath.isEmpty) {
      UppSchemeCache.replaceAll(const []);
      return const [];
    }

    final candidates = candidatesByPath.values.toList()
      ..sort((a, b) => p.basename(a.path).compareTo(p.basename(b.path)));
    final probe = pluginProber ?? probeBinary;

    final discovered = <UppPluginInfo>[];
    for (final file in candidates) {
      try {
        discovered.add(await probe(file.path));
      } catch (error) {
        commonPrint.log(
          'Skipping non-UPP executable ${file.path}: $error',
          logLevel: LogLevel.debug,
        );
      }
    }
    UppSchemeCache.replaceAll(discovered);
    return UppSchemeCache.plugins;
  }

  static Future<UppPluginInfo> probeBinary(String executablePath) async {
    final exeName = p.basename(executablePath);
    final result = await Process.run(
      executablePath,
      const ['--manifest'],
      stdoutEncoding: utf8,
      stderrEncoding: utf8,
    ).timeout(_manifestTimeout);
    if (result.exitCode != 0) {
      throw MessageException(
        '$exeName --manifest exited with code ${result.exitCode}',
      );
    }
    final dynamic decoded = jsonDecode(result.stdout as String);
    if (decoded is! Map) {
      throw MessageException('$exeName --manifest did not return a JSON object');
    }
    final manifest = UppManifest.fromJson(Map<String, dynamic>.from(decoded));
    return UppPluginInfo(
      exePath: executablePath,
      exeName: exeName,
      manifest: manifest,
    );
  }

  static Future<UppPluginInfo> installPluginFromFile(
    String sourcePath, {
    String? directoryPath,
  }) async {
    final probed = await probeBinary(sourcePath);
    final dirPath = directoryPath ?? pluginsDirPath;
    final targetDir = Directory(dirPath);
    await targetDir.create(recursive: true);

    final targetPath = p.join(dirPath, p.basename(sourcePath));
    final normalizedSrc = p.normalize(File(sourcePath).absolute.path);
    final normalizedDst = p.normalize(File(targetPath).absolute.path);
    if (normalizedSrc.toLowerCase() != normalizedDst.toLowerCase()) {
      await File(sourcePath).copy(targetPath);
    }
    if (!system.isWindows) {
      await Process.run('chmod', ['+x', targetPath]);
    }
    await discoverAll(directoryPath: dirPath);
    return UppSchemeCache.byType(probed.manifest.protocolType) ?? probed;
  }

  static Future<void> removePlugin(
    UppPluginInfo plugin, {
    String? directoryPath,
  }) async {
    final file = File(plugin.exePath);
    if (await file.exists()) {
      await file.delete();
    }
    await discoverAll(directoryPath: directoryPath);
  }

  static bool _isCandidateExecutable(String filePath) {
    if (system.isWindows) {
      return p.extension(filePath).toLowerCase() == '.exe';
    }
    if (system.isAndroid) {
      return isAndroidUppPluginFileName(p.basename(filePath));
    }
    final base = p.basename(filePath);
    if (base.startsWith('.')) {
      return false;
    }
    final ext = p.extension(filePath).toLowerCase();
    return ext.isEmpty || ext == '.bin' || ext == '.sh';
  }
}

/// Ready-to-copy prompt for generating new UPP v1 private protocol plugins with AI.
const String kUppAiGeneratorPrompt = '''
Design and implement a private anti-DPI proxy protocol client+server in Rust or Go.
The client binary MUST implement the UPP v1 plugin ABI:
1. `--manifest`: print UPP v1 JSON (`api_version: 1`, unique `protocol_type`, `display_name`, `uri_scheme`, `capabilities`, `fields`) to stdout and exit 0.
2. `--upp-stdio`: write logs only to stderr, read JSON-Lines (`configure`, `stats`, `shutdown`) from stdin, write JSON-Lines (`ready`, `stats`, `log`, `error`) to stdout, bind dynamic `127.0.0.1:0` SOCKS5 TCP+UDP listeners enforcing RFC 1929 `username=="upp"` & constant-time `password==local_token`, support optional `upstream_proxy`, and exit 0 immediately on stdin EOF.
''';
