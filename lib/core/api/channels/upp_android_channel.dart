import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/core/api/channels/ffi_channel.dart';
import 'package:fl_clash/core/api/frame_channel.dart';
import 'package:fl_clash/enum/enum.dart';
import 'package:flutter/foundation.dart';
import 'package:path/path.dart' as p;

const _concordIpcLabel = 'concord-ipc/1';
const _roleInitiator = 1;
const _roleResponder = 2;
const _nonceLen = 16;
const _proofLen = 32;
const _maxFrameLen = 256 * 1024 * 1024;
const _handshakeTimeout = Duration(seconds: 3);
const _readyTimeout = Duration(seconds: 7);
const _maxStderrTailLines = 10;

/// Live diagnostic snapshot for the Android UPP daemon bridge.
@immutable
final class UppAndroidBridgeStatus {
  /// One of `'idle'`, `'connecting'`, `'connected'`, or `'fallback'`.
  final String phase;
  final String? bridgePath;
  final int? daemonPort;
  final List<String> daemonPlugins;
  final String? lastError;
  final List<String> stderrTail;

  const UppAndroidBridgeStatus({
    this.phase = 'idle',
    this.bridgePath,
    this.daemonPort,
    this.daemonPlugins = const [],
    this.lastError,
    this.stderrTail = const [],
  });

  UppAndroidBridgeStatus copyWith({
    String? phase,
    String? bridgePath,
    bool clearBridgePath = false,
    int? daemonPort,
    bool clearDaemonPort = false,
    List<String>? daemonPlugins,
    String? lastError,
    bool clearLastError = false,
    List<String>? stderrTail,
  }) {
    return UppAndroidBridgeStatus(
      phase: phase ?? this.phase,
      bridgePath: clearBridgePath ? null : (bridgePath ?? this.bridgePath),
      daemonPort: clearDaemonPort ? null : (daemonPort ?? this.daemonPort),
      daemonPlugins: daemonPlugins ?? this.daemonPlugins,
      lastError: clearLastError ? null : (lastError ?? this.lastError),
      stderrTail: stderrTail ?? this.stderrTail,
    );
  }
}

/// Process-wide notifier surfaced inside Android `UppPluginsView` for live bridge diagnostics.
final ValueNotifier<UppAndroidBridgeStatus> uppAndroidBridgeStatus =
    ValueNotifier<UppAndroidBridgeStatus>(const UppAndroidBridgeStatus());

/// Computes a byte-exact `concord-ipc/1` HMAC-SHA256 handshake proof matching `morph-upp/src/ipc.rs`.
Uint8List computeConcordIpcProof(
  String tokenHex,
  int role,
  List<int> nonceI,
  List<int> nonceR,
) {
  final keyBytes = utf8.encode(tokenHex);
  final labelBytes = utf8.encode(_concordIpcLabel);
  final msg = BytesBuilder(copy: false)
    ..add(labelBytes)
    ..addByte(role)
    ..add(nonceI)
    ..add(nonceR);
  final digest = Hmac(sha256, keyBytes).convert(msg.takeBytes());
  return Uint8List.fromList(digest.bytes);
}

bool _constantTimeEquals(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff == 0;
}

String _generateTokenHex() {
  final rng = Random.secure();
  final buf = StringBuffer();
  for (var i = 0; i < 16; i++) {
    buf.write(rng.nextInt(256).toRadixString(16).padLeft(2, '0'));
  }
  return buf.toString();
}

Uint8List _encodeConcordFrame(List<int> payload) {
  final out = Uint8List(4 + payload.length);
  ByteData.sublistView(out, 0, 4).setUint32(0, payload.length, Endian.little);
  out.setRange(4, out.length, payload);
  return out;
}

/// Single-subscription buffered `u32 LE` frame reader for a Dart `Socket`.
final class _ConcordFrameSocket {
  final Socket socket;
  final List<int> _buffer = [];
  final List<Uint8List> _queuedFrames = [];
  Completer<Uint8List>? _waiter;
  void Function(Uint8List frame)? _onFrame;
  void Function(Object? error)? _onClosed;
  bool _closed = false;

  _ConcordFrameSocket(this.socket) {
    socket.listen(
      _onData,
      onError: (Object err) => _finish(err),
      onDone: () => _finish(null),
      cancelOnError: true,
    );
  }

  void sendFrame(List<int> payload) {
    if (_closed) return;
    socket.add(_encodeConcordFrame(payload));
  }

  Future<Uint8List> readNextFrame(Duration timeout) {
    if (_queuedFrames.isNotEmpty) {
      return Future.value(_queuedFrames.removeAt(0));
    }
    if (_closed) {
      return Future.error(StateError('IPC socket closed before frame arrived'));
    }
    final completer = Completer<Uint8List>();
    _waiter = completer;
    return completer.future.timeout(timeout);
  }

  void attachListener({
    required void Function(Uint8List frame) onFrame,
    required void Function(Object? error) onClosed,
  }) {
    _onFrame = onFrame;
    _onClosed = onClosed;
    while (_queuedFrames.isNotEmpty) {
      onFrame(_queuedFrames.removeAt(0));
    }
    if (_closed) {
      onClosed(null);
    }
  }

  void _onData(Uint8List chunk) {
    _buffer.addAll(chunk);
    while (_buffer.length >= 4) {
      final header = Uint8List.fromList(_buffer.sublist(0, 4));
      final frameLen = ByteData.sublistView(header).getUint32(0, Endian.little);
      if (frameLen > _maxFrameLen) {
        _finish(StateError('IPC frame length $frameLen exceeds limit'));
        return;
      }
      if (_buffer.length < 4 + frameLen) {
        return;
      }
      final payload = Uint8List.fromList(_buffer.sublist(4, 4 + frameLen));
      _buffer.removeRange(0, 4 + frameLen);
      final waiter = _waiter;
      if (waiter != null) {
        _waiter = null;
        if (!waiter.isCompleted) waiter.complete(payload);
      } else if (_onFrame case final cb?) {
        cb(payload);
      } else {
        _queuedFrames.add(payload);
      }
    }
  }

  void _finish(Object? error) {
    if (_closed) return;
    _closed = true;
    final waiter = _waiter;
    _waiter = null;
    if (waiter != null && !waiter.isCompleted) {
      waiter.completeError(error ?? StateError('IPC socket closed'));
    }
    _onClosed?.call(error);
  }

  void destroy() {
    _closed = true;
    try {
      socket.destroy();
    } catch (_) {}
  }
}

Future<_ConcordFrameSocket> _dialDaemonRole({
  required int port,
  required String tokenHex,
  required int roleByte,
}) async {
  final raw = await Socket.connect(
    InternetAddress.loopbackIPv4,
    port,
    timeout: _handshakeTimeout,
  );
  raw.setOption(SocketOption.tcpNoDelay, true);
  final conn = _ConcordFrameSocket(raw);
  try {
    final rng = Random.secure();
    final nonceI = Uint8List.fromList(List.generate(_nonceLen, (_) => rng.nextInt(256)));
    conn.sendFrame(nonceI);
    final resp = await conn.readNextFrame(_handshakeTimeout);
    if (resp.length != _nonceLen + _proofLen) {
      throw StateError('Invalid concord-ipc/1 responder frame length: ${resp.length}');
    }
    final nonceR = resp.sublist(0, _nonceLen);
    final respProof = resp.sublist(_nonceLen);
    final expectedResp = computeConcordIpcProof(tokenHex, _roleResponder, nonceI, nonceR);
    if (!_constantTimeEquals(respProof, expectedResp)) {
      throw StateError('concord-ipc/1 responder HMAC verification failed');
    }
    final initProof = computeConcordIpcProof(tokenHex, _roleInitiator, nonceI, nonceR);
    conn.sendFrame(initProof);
    conn.sendFrame([roleByte]);
    return conn;
  } catch (_) {
    conn.destroy();
    rethrow;
  }
}

/// Process-wide singleton managing `libupp_flclash_bridge.so --android-daemon` across UI reconnects.
final class _UppAndroidDaemon {
  static _UppAndroidDaemon? _instance;

  final String bridgePath;
  Process? _process;
  int? _port;
  String? _tokenHex;
  List<String> _plugins = const [];
  final List<String> _stderrLines = [];
  Future<({int port, String tokenHex, List<String> plugins, bool reused})>?
  _starting;

  _UppAndroidDaemon(this.bridgePath);

  static _UppAndroidDaemon forPath(String path) {
    if (_instance == null || _instance!.bridgePath != path) {
      _instance?.invalidateIfDeadOrReset();
      _instance = _UppAndroidDaemon(path);
    }
    return _instance!;
  }

  void _appendStderr(String line) {
    final trimmed = line.trim();
    if (trimmed.isEmpty) return;
    _stderrLines.add(trimmed);
    if (_stderrLines.length > _maxStderrTailLines) {
      _stderrLines.removeRange(0, _stderrLines.length - _maxStderrTailLines);
    }
    uppAndroidBridgeStatus.value = uppAndroidBridgeStatus.value.copyWith(
      stderrTail: List.unmodifiable(_stderrLines),
    );
  }

  /// Drops any cached daemon handle and kills the stale process so the next connect respawns cleanly.
  void invalidateIfDeadOrReset() {
    final proc = _process;
    _process = null;
    _port = null;
    _tokenHex = null;
    _plugins = const [];
    _starting = null;
    try {
      proc?.kill(ProcessSignal.sigkill);
    } catch (_) {}
  }

  Future<({int port, String tokenHex, List<String> plugins, bool reused})>
  ensureRunning({
    List<String> apkPaths = const [],
    List<String> pluginPaths = const [],
    String? tempDir,
  }) {
    final port = _port;
    final token = _tokenHex;
    if (_process != null && port != null && token != null) {
      return Future.value((
        port: port,
        tokenHex: token,
        plugins: _plugins,
        reused: true,
      ));
    }
    return _starting ??= _start(
      apkPaths: apkPaths,
      pluginPaths: pluginPaths,
      tempDir: tempDir,
    ).whenComplete(() => _starting = null);
  }

  Future<({int port, String tokenHex, List<String> plugins, bool reused})>
  _start({
    List<String> apkPaths = const [],
    List<String> pluginPaths = const [],
    String? tempDir,
  }) async {
    final tokenHex = _generateTokenHex();
    _stderrLines.clear();
    final proc = await Process.start(
      bridgePath,
      ['--android-daemon', '$pid'],
      environment: {
        'UPP_PLUGINS_DIR': p.dirname(bridgePath),
        if (pluginPaths.isNotEmpty) 'UPP_PLUGIN_BINS': pluginPaths.join(':'),
        if (apkPaths.isNotEmpty) 'UPP_ANDROID_APK_PATHS': apkPaths.join(':'),
        if (tempDir != null && tempDir.isNotEmpty) 'TMPDIR': tempDir,
        'RUST_LOG': 'morph_upp=info,warn',
      },
    );
    unawaited(
      proc.stderr
          .transform(utf8.decoder)
          .transform(const LineSplitter())
          .forEach((line) {
            final text = line.trim();
            if (text.isNotEmpty) {
              _appendStderr(text);
              commonPrint.log(
                'UPP Android daemon: $text',
                logLevel: LogLevel.warning,
              );
            }
          }),
    );

    final readyCompleter = Completer<({int port, List<String> plugins})>();
    final stdoutSub = proc.stdout
        .transform(utf8.decoder)
        .transform(const LineSplitter())
        .listen(
          (line) {
            if (readyCompleter.isCompleted) return;
            try {
              final dynamic decoded = jsonDecode(line);
              if (decoded is Map && decoded['status'] == 'ready') {
                final port = decoded['port'];
                final rawPlugins = decoded['plugins'];
                final plugins = <String>[
                  if (rawPlugins is List)
                    for (final item in rawPlugins)
                      if (item is String && item.trim().isNotEmpty) item.trim(),
                ];
                if (port is int && port > 0) {
                  readyCompleter.complete((port: port, plugins: plugins));
                }
              }
            } catch (_) {}
          },
          onDone: () {
            if (!readyCompleter.isCompleted) {
              readyCompleter.completeError(
                StateError('UPP Android daemon exited before ready'),
              );
            }
          },
        );

    // Keep proc.stdin open after flushing the token so the daemon exits cleanly on parent EOF.
    proc.stdin.writeln(tokenHex);
    await proc.stdin.flush();

    try {
      final ready = await readyCompleter.future.timeout(_readyTimeout);
      _process = proc;
      _port = ready.port;
      _tokenHex = tokenHex;
      _plugins = List.unmodifiable(ready.plugins);
      unawaited(
        proc.exitCode.then((code) {
          if (_process == proc) {
            _process = null;
            _port = null;
            _tokenHex = null;
            _plugins = const [];
            _appendStderr('daemon exited with code $code');
            commonPrint.log(
              'UPP Android daemon exited with code $code',
              logLevel: LogLevel.warning,
            );
          }
        }),
      );
      return (
        port: ready.port,
        tokenHex: tokenHex,
        plugins: _plugins,
        reused: false,
      );
    } catch (_) {
      await stdoutSub.cancel();
      proc.kill(ProcessSignal.sigkill);
      rethrow;
    }
  }
}

/// Android [SessionFrameChannel] routing JSON-RPC frames through `libupp_flclash_bridge.so`
/// into [FfiFrameChannel], with automatic direct-FFI fallback if the daemon is unavailable.
final class UppAndroidFrameChannel implements SessionFrameChannel {
  final FfiFrameChannel _inner;
  final String? _bridgePathOverride;
  final StreamController<Uint8List> _frames =
      StreamController<Uint8List>.broadcast();
  final StreamController<ChannelEvent> _events =
      StreamController<ChannelEvent>.broadcast();

  StreamSubscription<Uint8List>? _innerFrameSub;
  StreamSubscription<ChannelEvent>? _innerEventSub;
  _ConcordFrameSocket? _hostSock;
  _ConcordFrameSocket? _origSock;
  bool _fallbackDirect = false;
  bool _connecting = false;
  int _generation = 0;
  int? _activeGeneration;
  int _connectSerial = 0;

  UppAndroidFrameChannel({
    required FfiFrameChannel inner,
    String? bridgePath,
  }) : _inner = inner,
       _bridgePathOverride = bridgePath;

  @override
  Stream<Uint8List> get frames => _frames.stream;

  @override
  Stream<ChannelEvent> get events => _events.stream;

  @override
  int? get generation => _activeGeneration;

  @override
  void connect() {
    if (_activeGeneration != null || _connecting) return;
    _connecting = true;
    final serial = ++_connectSerial;
    unawaited(_connectBridge(serial));
  }

  void _attachDirectFallback(int serial, [Object? reason, String? bridgePath]) {
    final reasonText = reason?.toString() ?? 'libupp_flclash_bridge.so not found';
    if (reason != null) {
      commonPrint.log(
        'UPP Android bridge unavailable, falling back to direct FfiFrameChannel: $reason',
        logLevel: LogLevel.warning,
      );
    }
    uppAndroidBridgeStatus.value = uppAndroidBridgeStatus.value.copyWith(
      phase: 'fallback',
      bridgePath: bridgePath,
      clearDaemonPort: true,
      daemonPlugins: const [],
      lastError: reasonText,
    );
    if (_inner.generation == null) {
      _inner.connect();
    }
    _fallbackDirect = true;
    _innerFrameSub = _inner.frames.listen((frame) {
      if (serial == _connectSerial && !_frames.isClosed) {
        _frames.add(frame);
      }
    });
    _innerEventSub = _inner.events.listen((event) {
      if (serial == _connectSerial && event is ChannelDisconnected) {
        disconnect(event.error);
      }
    });
    _activeGeneration = ++_generation;
    if (!_events.isClosed) {
      _events.add(ChannelConnected(_activeGeneration!));
    }
  }

  Future<void> _connectBridge(int serial) async {
    String? resolvedBridgePath;
    try {
      uppAndroidBridgeStatus.value = uppAndroidBridgeStatus.value.copyWith(
        phase: 'connecting',
        clearLastError: true,
      );
      final layout = await UppPluginScanner.ensureAndroidLayout();
      if (serial != _connectSerial) return;
      final bridgePath =
          _bridgePathOverride ??
          layout?.bridgePath ??
          UppPluginScanner.resolveAndroidBridgeBinaryPath();
      resolvedBridgePath = bridgePath;
      if (bridgePath == null) {
        _attachDirectFallback(serial, null, null);
        return;
      }
      uppAndroidBridgeStatus.value = uppAndroidBridgeStatus.value.copyWith(
        phase: 'connecting',
        bridgePath: bridgePath,
        clearLastError: true,
      );
      final daemon = _UppAndroidDaemon.forPath(bridgePath);
      var info = await daemon.ensureRunning(
        apkPaths: layout?.apkPaths ?? const [],
        pluginPaths: layout?.pluginPaths ?? const [],
        tempDir: layout?.tempDir,
      );
      if (serial != _connectSerial) return;
      _ConcordFrameSocket host;
      _ConcordFrameSocket orig;
      try {
        host = await _dialDaemonRole(
          port: info.port,
          tokenHex: info.tokenHex,
          roleByte: 0x48, // 'H'
        );
        if (serial != _connectSerial) {
          host.destroy();
          return;
        }
        try {
          orig = await _dialDaemonRole(
            port: info.port,
            tokenHex: info.tokenHex,
            roleByte: 0x4F, // 'O'
          );
        } catch (_) {
          host.destroy();
          rethrow;
        }
      } catch (_) {
        if (!info.reused || serial != _connectSerial) rethrow;
        // Cached daemon died between sessions; invalidate and respawn once before falling back.
        daemon.invalidateIfDeadOrReset();
        info = await daemon.ensureRunning(
          apkPaths: layout?.apkPaths ?? const [],
          pluginPaths: layout?.pluginPaths ?? const [],
          tempDir: layout?.tempDir,
        );
        if (serial != _connectSerial) return;
        host = await _dialDaemonRole(
          port: info.port,
          tokenHex: info.tokenHex,
          roleByte: 0x48, // 'H'
        );
        if (serial != _connectSerial) {
          host.destroy();
          return;
        }
        try {
          orig = await _dialDaemonRole(
            port: info.port,
            tokenHex: info.tokenHex,
            roleByte: 0x4F, // 'O'
          );
        } catch (_) {
          host.destroy();
          rethrow;
        }
      }
      if (serial != _connectSerial) {
        host.destroy();
        orig.destroy();
        return;
      }
      if (_inner.generation == null) {
        _inner.connect();
      }
      _hostSock = host;
      _origSock = orig;
      _fallbackDirect = false;

      host.attachListener(
        onFrame: (frame) {
          if (serial == _connectSerial && !_frames.isClosed) {
            _frames.add(frame);
          }
        },
        onClosed: (err) {
          if (serial == _connectSerial) disconnect(err);
        },
      );
      orig.attachListener(
        onFrame: (frame) {
          if (serial == _connectSerial) {
            try {
              _inner.send(frame);
            } catch (err) {
              disconnect(err);
            }
          }
        },
        onClosed: (err) {
          if (serial == _connectSerial) disconnect(err);
        },
      );
      _innerFrameSub = _inner.frames.listen((frame) {
        if (serial == _connectSerial) {
          orig.sendFrame(frame);
        }
      });
      _innerEventSub = _inner.events.listen((event) {
        if (serial == _connectSerial && event is ChannelDisconnected) {
          disconnect(event.error);
        }
      });
      _activeGeneration = ++_generation;
      uppAndroidBridgeStatus.value = uppAndroidBridgeStatus.value.copyWith(
        phase: 'connected',
        bridgePath: bridgePath,
        daemonPort: info.port,
        daemonPlugins: info.plugins,
        clearLastError: true,
      );
      if (!_events.isClosed) {
        _events.add(ChannelConnected(_activeGeneration!));
      }
    } catch (error) {
      if (serial != _connectSerial) return;
      _attachDirectFallback(serial, error, resolvedBridgePath);
    } finally {
      if (serial == _connectSerial) {
        _connecting = false;
      }
    }
  }

  @override
  void disconnect([Object? error]) {
    _connectSerial++;
    _connecting = false;
    final prevGen = _activeGeneration;
    _activeGeneration = null;
    _fallbackDirect = false;
    unawaited(_innerFrameSub?.cancel());
    _innerFrameSub = null;
    unawaited(_innerEventSub?.cancel());
    _innerEventSub = null;
    _hostSock?.destroy();
    _hostSock = null;
    _origSock?.destroy();
    _origSock = null;
    _inner.disconnect(error);
    if (prevGen != null && !_events.isClosed) {
      _events.add(ChannelDisconnected(prevGen, error: error));
    }
  }

  @override
  Future<int> waitUntilConnected(Duration timeout) {
    final live = _activeGeneration;
    if (live != null) {
      return Future.value(live);
    }
    return events
        .firstWhere((event) => event is ChannelConnected)
        .then((event) => (event as ChannelConnected).generation)
        .timeout(timeout);
  }

  @override
  void send(List<int> frame) {
    if (_activeGeneration == null) {
      throw StateError('The UPP Android Core session is closed');
    }
    if (_fallbackDirect) {
      _inner.send(frame);
      return;
    }
    final host = _hostSock;
    if (host == null) {
      throw StateError('The UPP Android bridge socket is closed');
    }
    host.sendFrame(frame);
  }

  @override
  Future<void> close() async {
    disconnect();
    await _inner.close();
    await _frames.close();
    await _events.close();
  }
}

/// Creates an Android [SessionFrameChannel], always routing through [UppAndroidFrameChannel]
/// so async layout discovery runs before deciding whether to launch `libupp_flclash_bridge.so`.
SessionFrameChannel createAndroidSessionChannel({
  void Function(int session)? onSession,
}) {
  final inner = FfiFrameChannel(onSession: onSession);
  return UppAndroidFrameChannel(inner: inner);
}
