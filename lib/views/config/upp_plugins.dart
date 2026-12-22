import 'dart:async';
import 'dart:io';

import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/core/api/channels/upp_android_channel.dart';
import 'package:fl_clash/features/form/form.dart';
import 'package:fl_clash/models/models.dart';
import 'package:fl_clash/providers/providers.dart';
import 'package:fl_clash/ui/icons/icons.dart';
import 'package:fl_clash/views/profiles/custom/custom_proxy_edit.dart';
import 'package:fl_clash/widgets/widgets.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

/// Native UPP v1 Custom Protocol Plugin Manager view inside FlClash.
class UppPluginsView extends ConsumerStatefulWidget {
  const UppPluginsView({super.key});

  @override
  ConsumerState<UppPluginsView> createState() => _UppPluginsViewState();
}

class _UppPluginsViewState extends ConsumerState<UppPluginsView> {
  bool _busy = false;

  Future<void> _handleImportPlugin() async {
    if (_busy) return;
    final picked = await picker.pickerFile();
    final sourcePath = picked?.path;
    if (sourcePath == null || sourcePath.isEmpty || !mounted) {
      return;
    }
    setState(() => _busy = true);
    try {
      final installed = await ref
          .read(uppPluginsProvider.notifier)
          .installFromFile(sourcePath);
      if (!mounted) return;
      final restartOk = await ref
          .read(setupActionProvider.notifier)
          .restartCore()
          .catchError((Object _) => false);
      if (!mounted) return;
      await dialogs.showAlert(
        title: 'UPP 插件已安装',
        message: TextSpan(
          text:
              '已成功加载协议 ${installed.manifest.displayName} '
              '(${installed.manifest.protocolType} · ${installed.manifest.uriScheme}://)\n'
              '${restartOk ? '核心已自动重载生效。' : '请重启核心或重新应用配置使新协议生效。'}',
        ),
      );
    } catch (error) {
      if (!mounted) return;
      await dialogs.showAlert(
        title: '导入插件失败',
        message: TextSpan(
          text:
              '所选文件不是合法的 UPP v1 协议插件：\n${compactError(error)}\n\n'
              '提示：插件可执行文件必须支持 --manifest 并输出 api_version: 1 的 JSON 清单。',
        ),
      );
    } finally {
      if (mounted) {
        setState(() => _busy = false);
      }
    }
  }

  Future<void> _handleRefresh() async {
    if (_busy) return;
    setState(() => _busy = true);
    try {
      await ref.read(uppPluginsProvider.notifier).refresh();
    } finally {
      if (mounted) {
        setState(() => _busy = false);
      }
    }
  }

  Future<void> _handleRestartCore() async {
    if (_busy) return;
    setState(() => _busy = true);
    try {
      await ref
          .read(setupActionProvider.notifier)
          .restartCore()
          .catchError((Object _) => false);
    } finally {
      if (mounted) {
        setState(() => _busy = false);
      }
    }
  }

  Widget _buildAndroidBridgeSection() {
    return ValueListenableBuilder<UppAndroidBridgeStatus>(
      valueListenable: uppAndroidBridgeStatus,
      builder: (context, status, _) {
        final title = switch (status.phase) {
          'connected' => 'UPP 桥接守护: 已接管核心 (端口 ${status.daemonPort})',
          'connecting' => 'UPP 桥接守护: 正在连接...',
          _ => 'UPP 桥接守护: 已回退直连核心',
        };
        final details = <String>[
          if (status.daemonPlugins.isNotEmpty)
            '桥接已加载协议: ${status.daemonPlugins.join(', ')}'
          else if (status.phase == 'connected')
            '桥接已加载协议: (无)',
          if (status.lastError != null && status.lastError!.isNotEmpty)
            '原因: ${status.lastError}',
          if (status.stderrTail.isNotEmpty)
            '日志: ${status.stderrTail.reversed.take(3).toList().reversed.join('\n')}',
        ];
        final subtitleText = details.isEmpty ? '等待核心会话连接...' : details.join('\n');
        return generateSection(
          title: 'Android UPP 桥接状态',
          items: [
            ListItem(
              leading: const GlyphIcon(AppGlyphs.info),
              title: Text(title),
              subtitle: Text(
                subtitleText,
                maxLines: 6,
                overflow: TextOverflow.ellipsis,
              ),
              trailing: TonalButton(
                size: TonalButtonSize.compact,
                glyph: AppGlyphs.refresh,
                label: '重启核心',
                onPressed: _busy ? null : _handleRestartCore,
              ),
            ),
          ],
        );
      },
    );
  }

  Future<void> _handleOpenPluginsDir() async {
    final dirPath = UppPluginScanner.pluginsDirPath;
    await Directory(dirPath).create(recursive: true);
    if (system.isWindows) {
      await Process.start('explorer.exe', [dirPath]);
    } else if (system.isMacOS) {
      await Process.start('open', [dirPath]);
    } else {
      await Process.start('xdg-open', [dirPath]);
    }
  }

  Future<void> _handleCopyAiPrompt() async {
    await Clipboard.setData(const ClipboardData(text: kUppAiGeneratorPrompt));
    if (!mounted) return;
    await dialogs.showAlert(
      title: '已复制 AI 协议生成提示词',
      message: const TextSpan(
        text:
            '直接粘贴给任意编程 AI 即可生成你专属的私有协议插件，'
            '编译出的可执行文件通过「导入协议插件」或放入 plugins 目录即可自动识别。',
      ),
    );
  }

  void _handleCreateNode(UppPluginInfo plugin) {
    final initial = CustomProxy(
      id: -1,
      definition: plugin.manifest.buildDefaultDefinition(),
    );
    showNestedFormSheet<CustomProxy>(
      context: context,
      profileId: null,
      overrides: [customProxyProvider.overrideWithBuild((_, _) => initial)],
      currentOf: (ref) => ref.read(customProxyProvider),
      formBuilder: (_) => const EditCustomProxyView(),
    );
  }

  Future<void> _handleRemovePlugin(UppPluginInfo plugin) async {
    final confirmed = await dialogs.showMessage(
      title: '移除协议插件',
      message: TextSpan(
        text:
            '确定移除 ${plugin.manifest.displayName} (${plugin.exeName})？\n'
            '移除后使用该协议的节点将无法启动，直到重新导入插件。',
      ),
      destructive: true,
      confirmText: context.appLocalizations.delete,
    );
    if (confirmed != true || !mounted) return;
    setState(() => _busy = true);
    try {
      await ref.read(uppPluginsProvider.notifier).removePlugin(plugin);
      await ref
          .read(setupActionProvider.notifier)
          .restartCore()
          .catchError((Object _) => false);
    } catch (error) {
      if (!mounted) return;
      await dialogs.showAlert(
        title: '移除插件失败',
        message: TextSpan(text: compactError(error)),
      );
    } finally {
      if (mounted) {
        setState(() => _busy = false);
      }
    }
  }

  Widget _buildPluginItem(UppPluginInfo plugin) {
    final m = plugin.manifest;
    final caps = m.capabilities.isEmpty ? 'tcp' : m.capabilities.join(', ');
    return ListItem(
      leading: const GlyphIcon(AppGlyphs.proxies),
      title: Text('${m.displayName} (${m.protocolType})'),
      subtitle: Text(
        '${m.uriScheme}:// · ${plugin.exeName} · $caps · ${m.fields.length} 个字段',
        maxLines: 2,
        overflow: TextOverflow.ellipsis,
      ),
      trailing: Row(
        mainAxisSize: MainAxisSize.min,
        spacing: 8,
        children: [
          TonalButton(
            size: TonalButtonSize.compact,
            glyph: AppGlyphs.add,
            label: '新建节点',
            onPressed: () => _handleCreateNode(plugin),
          ),
          if (!system.isAndroid)
            TonalButton(
              size: TonalButtonSize.compact,
              glyph: AppGlyphs.delete,
              label: '移除',
              onPressed: _busy ? null : () => _handleRemovePlugin(plugin),
            ),
        ],
      ),
      onTap: () => _handleCreateNode(plugin),
    );
  }

  @override
  Widget build(BuildContext context) {
    final pluginsAsync = ref.watch(uppPluginsProvider);
    final plugins = pluginsAsync.value ?? const <UppPluginInfo>[];
    return Scaffold(
      title: '自定义协议插件 (UPP v1)',
      isLoading: _busy || pluginsAsync.isLoading,
      iconActions: [
        IconButtonData(
          glyph: AppGlyphs.refresh,
          tooltip: '刷新插件列表',
          onPressed: _busy ? null : _handleRefresh,
        ),
      ],
      body: SectionsView(
        bottom: 20,
        children: [
          if (system.isAndroid) _buildAndroidBridgeSection(),
          generateSection(
            title: '插件管理',
            items: [
              if (system.isAndroid)
                const ListItem(
                  leading: GlyphIcon(AppGlyphs.info),
                  title: Text('APK 内置协议插件 (SELinux W^X 安全沙箱)'),
                  subtitle: Text(
                    'Android 10+ 仅允许执行 APK jniLibs 内置的 libupp_*.so 原生插件，已随安装包自动集成并热加载',
                  ),
                )
              else ...[
                ListItem(
                  leading: const GlyphIcon(AppGlyphs.importFile),
                  title: const Text('导入自定义协议插件'),
                  subtitle: const Text(
                    '选择实现 UPP v1 (--manifest / --upp-stdio) 的协议客户端，自动校验并热加载',
                  ),
                  onTap: _busy ? null : _handleImportPlugin,
                ),
                ListItem(
                  leading: const GlyphIcon(AppGlyphs.openExternal),
                  title: const Text('打开 plugins 插件目录'),
                  subtitle: Text(
                    UppPluginScanner.pluginsDirPath,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                  ),
                  onTap: _handleOpenPluginsDir,
                ),
              ],
              ListItem(
                leading: const GlyphIcon(AppGlyphs.copy),
                title: const Text('复制 AI 协议生成提示词 (UPP v1)'),
                subtitle: const Text('粘贴给任意 AI 一键生成可直接集成的私有协议插件'),
                onTap: _handleCopyAiPrompt,
              ),
            ],
          ),
          generateSection(
            title: '已加载协议 (${plugins.length})',
            last: true,
            items: plugins.isEmpty
                ? [
                    ListItem(
                      leading: const GlyphIcon(AppGlyphs.info),
                      title: const Text('尚未发现 UPP 协议插件'),
                      subtitle: Text(
                        system.isAndroid
                            ? '当前安装包未检测到内置 libupp_*.so 协议插件，请确认已安装带 UPP 的 APK 并点击右上角刷新。'
                            : '点击上方「导入自定义协议插件」，或将插件二进制放入 plugins 目录后点击刷新。',
                      ),
                    ),
                  ]
                : [for (final plugin in plugins) _buildPluginItem(plugin)],
          ),
        ],
      ),
    );
  }
}
