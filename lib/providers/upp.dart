import 'package:fl_clash/common/common.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

class UppPluginsNotifier extends AsyncNotifier<List<UppPluginInfo>> {
  @override
  Future<List<UppPluginInfo>> build() {
    return UppPluginScanner.discoverAll();
  }

  Future<List<UppPluginInfo>> refresh() async {
    state = const AsyncLoading();
    final next = await AsyncValue.guard(UppPluginScanner.discoverAll);
    state = next;
    return next.value ?? const [];
  }

  Future<UppPluginInfo> installFromFile(String sourcePath) async {
    final installed = await UppPluginScanner.installPluginFromFile(sourcePath);
    state = AsyncData(UppSchemeCache.plugins);
    return installed;
  }

  Future<void> removePlugin(UppPluginInfo plugin) async {
    await UppPluginScanner.removePlugin(plugin);
    state = AsyncData(UppSchemeCache.plugins);
  }
}

final uppPluginsProvider =
    AsyncNotifierProvider<UppPluginsNotifier, List<UppPluginInfo>>(
      UppPluginsNotifier.new,
    );
