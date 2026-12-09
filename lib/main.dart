import 'dart:async';
import 'dart:math';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

const ch = MethodChannel('aegis/engine');
const evCh = EventChannel('aegis/events');
const silver = Color(0xFFD0D5DB);

const Map<String, Map<String, String>> T = {
  'en': {
    'home': 'Shield', 'apps': 'Apps', 'logs': 'Events', 'set': 'Settings',
    'on': 'PROTECTED', 'off': 'TAP TO START', 'tap_stop': 'TAP TO STOP',
    'firewall': 'Firewall', 'dns': 'DNS Shield', 'wg': 'WireGuard', 'blockall': 'Kill switch',
    'st_none': 'No VPN', 'st_external': 'External VPN (Companion)', 'st_internal': 'Integrated engine', 'st_dropped': 'VPN connection lost',
    'd_none': 'Traffic is not protected by a VPN.',
    'd_external': 'Monitoring only. AEGIS does not filter packets of another VPN.',
    'd_internal': 'Traffic handled by the AEGIS engine.',
    'd_dropped': 'The external VPN disconnected. Traffic may be unprotected.',
    'idle': 'Idle: no app is blocked on this network.',
    'blocked': 'Blocked attempts', 'dns_blocked': 'DNS blocked', 'dns_allowed': 'DNS allowed',
    'activity': 'Network activity', 'dns_title': 'DNS', 'private_dns': 'Private DNS', 'none': 'none',
    'leak_test': 'Run leak check', 'leak_hint': 'Contacts ipify.org to read your public IPs.',
    'v_unprotected': 'No VPN active on this device.',
    'v_dns_risk': 'DNS risk: DNS servers match the underlying network or are missing.',
    'v_ipv6_risk': 'IPv6 risk: IPv6 is reachable while the VPN has no IPv6 route.',
    'v_unverified': 'Could not verify (no response).',
    'v_no_indicators': 'No leak indicators found. This is not a guarantee.',
    'shizuku': 'Shizuku', 'sz_off': 'Not running (app works normally)', 'sz_ask': 'Running - permission needed',
    'sz_granted': 'Authorized', 'sz_old': 'Version too old', 'sz_denied': 'Permission denied', 'sz_req': 'Request permission',
    'replace': 'Android allows one VPN at a time. Starting AEGIS replaces the external VPN. Continue?',
    'cancel': 'Cancel', 'ok': 'OK', 'denied': 'VPN permission was not granted.',
    'err_no_config': 'Import a WireGuard config in Settings first.', 'err_bad_config': 'Invalid WireGuard config.',
    'search': 'Search apps', 'wifi': 'Wi-Fi', 'mobile': 'Mobile',
    'pol_block': 'Blocklist', 'pol_allow': 'Allowlist',
    'pol_hint_block': 'Switch OFF = block internet for that app on that network.',
    'pol_hint_allow': 'Switch ON = allow internet. Everything else is blocked (system apps without launcher too).',
    'logs_empty': 'No events', 'clear': 'Clear', 'refresh': 'Refresh',
    'language': 'Language', 'policy': 'Firewall policy', 'kill': 'Kill switch (WireGuard)',
    'kill_hint': 'Best effort. For system-enforced protection enable Always-on VPN + Block connections without VPN in Android.',
    'logging': 'Local event log', 'upstream': 'DNS upstream', 'doh_url': 'DoH URL (https)', 'dot_host': 'DoT host',
    'list_url': 'Blocklist URL (https)', 'list_update': 'Update blocklist', 'list_info': 'Entries',
    'custom_block': 'Custom blocked domains (one per line)', 'custom_allow': 'Custom allowed domains (one per line)',
    'wg_import': 'WireGuard config', 'wg_hint': 'Paste a wg-quick config. It is stored encrypted (Android Keystore).',
    'wg_import_btn': 'Import', 'imported': 'Imported.', 'wg_yes': 'Config stored', 'wg_no': 'No config',
    'vpn_settings': 'Open Android VPN settings', 'updated': 'Updated', 'failed': 'Failed',
    'limits': 'Limits: one VPN at a time (Android). Firewall, DNS Shield and WireGuard run one at a time. No HTTPS interception.',
  },
  'ar': {
    'home': 'الحماية', 'apps': 'التطبيقات', 'logs': 'الأحداث', 'set': 'الإعدادات',
    'on': 'محمي', 'off': 'اضغط للتشغيل', 'tap_stop': 'اضغط للإيقاف',
    'firewall': 'جدار الحماية', 'dns': 'حماية DNS', 'wg': 'WireGuard', 'blockall': 'قاطع الطوارئ',
    'st_none': 'لا يوجد VPN', 'st_external': 'VPN خارجي (وضع المرافق)', 'st_internal': 'المحرك المدمج', 'st_dropped': 'انقطع اتصال VPN',
    'd_none': 'الاتصال غير محمي بـ VPN.',
    'd_external': 'مراقبة فقط. AEGIS لا يفلتر حزم VPN آخر.',
    'd_internal': 'الحركة تمر عبر محرك AEGIS.',
    'd_dropped': 'انفصل VPN الخارجي. قد يكون اتصالك غير محمي.',
    'idle': 'خامل: لا يوجد تطبيق محظور على هذه الشبكة.',
    'blocked': 'محاولات محجوبة', 'dns_blocked': 'DNS محجوب', 'dns_allowed': 'DNS مسموح',
    'activity': 'نشاط الشبكة', 'dns_title': 'DNS', 'private_dns': 'DNS الخاص', 'none': 'لا يوجد',
    'leak_test': 'فحص التسرب', 'leak_hint': 'يتصل بـ ipify.org لقراءة عناوين IP العامة.',
    'v_unprotected': 'لا يوجد VPN نشط على الجهاز.',
    'v_dns_risk': 'خطر DNS: خوادم DNS تطابق الشبكة الأصلية أو غير موجودة.',
    'v_ipv6_risk': 'خطر IPv6: IPv6 متاح بينما VPN بلا مسار IPv6.',
    'v_unverified': 'تعذر التحقق (لا استجابة).',
    'v_no_indicators': 'لا توجد مؤشرات تسرب. هذا ليس ضمانًا.',
    'shizuku': 'Shizuku', 'sz_off': 'غير يعمل (التطبيق يعمل عاديًا)', 'sz_ask': 'يعمل - يحتاج صلاحية',
    'sz_granted': 'مفعّل', 'sz_old': 'إصدار قديم', 'sz_denied': 'الصلاحية مرفوضة', 'sz_req': 'طلب الصلاحية',
    'replace': 'أندرويد يسمح بـ VPN واحد فقط. تشغيل AEGIS سيستبدل VPN الخارجي. متابعة؟',
    'cancel': 'إلغاء', 'ok': 'موافق', 'denied': 'لم تُمنح صلاحية VPN.',
    'err_no_config': 'استورد إعداد WireGuard من الإعدادات أولًا.', 'err_bad_config': 'إعداد WireGuard غير صالح.',
    'search': 'ابحث عن تطبيق', 'wifi': 'واي فاي', 'mobile': 'بيانات',
    'pol_block': 'قائمة حظر', 'pol_allow': 'قائمة سماح',
    'pol_hint_block': 'إيقاف المفتاح = حظر الإنترنت لذلك التطبيق على تلك الشبكة.',
    'pol_hint_allow': 'تشغيل المفتاح = سماح. كل ما عداه محظور (حتى تطبيقات النظام بلا أيقونة).',
    'logs_empty': 'لا توجد أحداث', 'clear': 'مسح', 'refresh': 'تحديث',
    'language': 'اللغة', 'policy': 'سياسة الجدار', 'kill': 'قاطع الطوارئ (WireGuard)',
    'kill_hint': 'أفضل جهد. للحماية المفروضة من النظام فعّل Always-on VPN مع حظر الاتصالات بدون VPN في أندرويد.',
    'logging': 'سجل أحداث محلي', 'upstream': 'خادم DNS', 'doh_url': 'رابط DoH (https)', 'dot_host': 'مضيف DoT',
    'list_url': 'رابط قائمة الحظر (https)', 'list_update': 'تحديث قائمة الحظر', 'list_info': 'عدد النطاقات',
    'custom_block': 'نطاقات حظر مخصصة (واحد في كل سطر)', 'custom_allow': 'نطاقات سماح مخصصة (واحد في كل سطر)',
    'wg_import': 'إعداد WireGuard', 'wg_hint': 'الصق إعداد wg-quick. يُخزن مشفرًا (Android Keystore).',
    'wg_import_btn': 'استيراد', 'imported': 'تم الاستيراد.', 'wg_yes': 'الإعداد محفوظ', 'wg_no': 'لا يوجد إعداد',
    'vpn_settings': 'فتح إعدادات VPN في أندرويد', 'updated': 'تم التحديث', 'failed': 'فشل',
    'limits': 'القيود: VPN واحد في أندرويد. الجدار وحماية DNS وWireGuard يعملون واحدًا في كل مرة. لا اعتراض لـ HTTPS.',
  },
};

String tr(String lang, String k) => T[lang]?[k] ?? T['en']![k] ?? k;

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const App());
}

class App extends StatefulWidget {
  const App({super.key});
  @override
  State<App> createState() => _AppS();
}

class _AppS extends State<App> {
  String lang = WidgetsBinding.instance.platformDispatcher.locale.languageCode == 'ar' ? 'ar' : 'en';
  @override
  void initState() {
    super.initState();
    ch.invokeMethod('settings').then((m) {
      final l = (m as Map)['lang'];
      if (l is String && l.isNotEmpty && mounted) setState(() => lang = l);
    });
  }

  void setLang(String l) {
    setState(() => lang = l);
    ch.invokeMethod('setSettings', {'lang': l});
  }

  @override
  Widget build(BuildContext context) => MaterialApp(
        debugShowCheckedModeBanner: false,
        theme: ThemeData(
          useMaterial3: true,
          brightness: Brightness.dark,
          scaffoldBackgroundColor: Colors.black,
          colorScheme: const ColorScheme.dark(primary: silver, surface: Color(0xFF0B0B0D)),
        ),
        builder: (c, w) => Directionality(textDirection: lang == 'ar' ? TextDirection.rtl : TextDirection.ltr, child: w!),
        home: Home(lang: lang, setLang: setLang),
      );
}

Widget card(Widget child, {Color? border}) => Container(
      margin: const EdgeInsets.only(bottom: 12),
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: const Color(0xFF0E0E11),
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: border ?? const Color(0xFF26272B)),
      ),
      child: child,
    );

class Home extends StatefulWidget {
  final String lang;
  final void Function(String) setLang;
  const Home({super.key, required this.lang, required this.setLang});
  @override
  State<Home> createState() => _HomeS();
}

class _HomeS extends State<Home> {
  int tab = 0;
  Map<String, dynamic> s = {};
  StreamSubscription? sub;
  final hist = <double>[];
  int last = 0;
  String mode = 'firewall';
  bool busy = false;
  Map? leak;
  bool leakBusy = false;
  String t(String k) => tr(widget.lang, k);

  @override
  void initState() {
    super.initState();
    ch.invokeMethod('settings').then((m) {
      if (m is Map && m['mode'] is String && mounted) setState(() => mode = m['mode'] as String);
    });
    sub = evCh.receiveBroadcastStream().listen((e) {
      if (!mounted) return;
      final m = Map<String, dynamic>.from(e as Map);
      final tot = ((m['blocked'] ?? 0) as int) + ((m['dnsBlocked'] ?? 0) as int);
      hist.add(max(0, tot - last).toDouble());
      if (hist.length > 40) hist.removeAt(0);
      last = tot;
      setState(() => s = m);
    });
  }

  @override
  void dispose() {
    sub?.cancel();
    super.dispose();
  }

  void snack(String m) => ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(m)));

  Future<bool> confirm(String m) async =>
      (await showDialog<bool>(
        context: context,
        builder: (c) => AlertDialog(content: Text(m), actions: [
          TextButton(onPressed: () => Navigator.pop(c, false), child: Text(t('cancel'))),
          TextButton(onPressed: () => Navigator.pop(c, true), child: Text(t('ok'))),
        ]),
      )) ==
      true;

  Future<void> toggle() async {
    if (busy) return;
    setState(() => busy = true);
    try {
      final on = ((s['mode'] ?? '') as String).isNotEmpty;
      if (on) {
        await ch.invokeMethod('stop');
      } else {
        if (s['vpn'] == 'external' && !await confirm(t('replace'))) return;
        final ok = await ch.invokeMethod('prepare');
        if (ok != true) {
          snack(t('denied'));
          return;
        }
        final r = await ch.invokeMethod('start', {'mode': mode});
        if (r != 'ok') snack(t('err_$r'));
      }
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  Widget dash() {
    final cur = (s['mode'] ?? '') as String;
    final on = cur.isNotEmpty;
    final vpn = (s['vpn'] ?? 'none') as String;
    final idle = s['idle'] == true;
    final bad = vpn == 'dropped';
    final col = bad ? Colors.redAccent : (on || vpn == 'external') ? Colors.white : Colors.grey;
    final sz = (s['shizuku'] ?? {}) as Map;
    final szKey = sz['alive'] != true ? 'sz_off' : {'granted': 'sz_granted', 'ask': 'sz_ask', 'denied': 'sz_denied', 'old': 'sz_old'}[sz['perm']] ?? 'sz_off';
    final dns = ((s['dns'] ?? []) as List).join(', ');
    return ListView(padding: const EdgeInsets.all(16), children: [
      const SizedBox(height: 8),
      Center(
        child: GestureDetector(
          onTap: toggle,
          child: AnimatedContainer(
            duration: const Duration(milliseconds: 500),
            curve: Curves.easeOutCubic,
            width: 170,
            height: 170,
            decoration: BoxDecoration(
              shape: BoxShape.circle,
              color: on ? const Color(0xFF15161A) : Colors.black,
              border: Border.all(color: col, width: on ? 3 : 1.5),
              boxShadow: on ? [BoxShadow(color: silver.withOpacity(.35), blurRadius: 36, spreadRadius: 4)] : [],
            ),
            child: busy
                ? const Center(child: CircularProgressIndicator(strokeWidth: 2))
                : Column(mainAxisAlignment: MainAxisAlignment.center, children: [
                    Icon(Icons.shield_outlined, size: 56, color: col),
                    const SizedBox(height: 8),
                    Text(on ? t(cur == 'blockall' ? 'blockall' : 'on') : t('off'), style: TextStyle(color: col, fontWeight: FontWeight.w600, fontSize: 12)),
                  ]),
          ),
        ),
      ),
      const SizedBox(height: 16),
      SegmentedButton<String>(
        segments: [
          ButtonSegment(value: 'firewall', label: Text(t('firewall'), style: const TextStyle(fontSize: 12))),
          ButtonSegment(value: 'dns', label: Text(t('dns'), style: const TextStyle(fontSize: 12))),
          ButtonSegment(value: 'wg', label: Text(t('wg'), style: const TextStyle(fontSize: 12))),
        ],
        selected: {mode},
        onSelectionChanged: on
            ? null
            : (v) {
                setState(() => mode = v.first);
                ch.invokeMethod('setSettings', {'mode': mode});
              },
      ),
      const SizedBox(height: 16),
      card(
        Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text(t('st_$vpn'), style: TextStyle(fontSize: 16, fontWeight: FontWeight.w600, color: col)),
          const SizedBox(height: 4),
          Text(idle ? t('idle') : t('d_$vpn'), style: const TextStyle(color: Colors.white70, fontSize: 13)),
          if (bad)
            TextButton(onPressed: () => ch.invokeMethod('ackDrop'), child: Text(t('ok'))),
        ]),
        border: bad ? Colors.redAccent : null,
      ),
      Row(children: [
        for (final e in [['blocked', s['blocked']], ['dns_blocked', s['dnsBlocked']], ['dns_allowed', s['dnsAllowed']]])
          Expanded(
            child: card(Column(children: [
              Text('${e[1] ?? 0}', style: const TextStyle(fontSize: 20, fontWeight: FontWeight.w700)),
              const SizedBox(height: 2),
              Text(t(e[0] as String), textAlign: TextAlign.center, style: const TextStyle(fontSize: 10, color: Colors.white60)),
            ])),
          ),
      ]),
      card(Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Text(t('activity'), style: const TextStyle(color: Colors.white70, fontSize: 12)),
        const SizedBox(height: 8),
        SizedBox(height: 56, width: double.infinity, child: CustomPaint(painter: _Spark(List.of(hist)))),
      ])),
      card(Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Text('${t('dns_title')}: ${dns.isEmpty ? t('none') : dns}', style: const TextStyle(fontSize: 13)),
        Text('${t('private_dns')}: ${s['privateDns'] == true ? 'ON' : 'OFF'}   |   ${s['net'] ?? ''}', style: const TextStyle(fontSize: 12, color: Colors.white60)),
        const SizedBox(height: 8),
        OutlinedButton(
          onPressed: leakBusy
              ? null
              : () async {
                  setState(() => leakBusy = true);
                  final r = await ch.invokeMethod('leak');
                  if (mounted) setState(() { leak = r as Map?; leakBusy = false; });
                },
          child: Text(leakBusy ? '...' : t('leak_test')),
        ),
        if (leak != null) ...[
          const SizedBox(height: 6),
          Text(t('v_${leak!['verdict']}'), style: const TextStyle(fontSize: 13)),
          Text('IPv4: ${leak!['ip4'] ?? '-'}   IPv6: ${leak!['ip6'] ?? '-'}', style: const TextStyle(fontSize: 11, color: Colors.white54)),
        ] else
          Text(t('leak_hint'), style: const TextStyle(fontSize: 11, color: Colors.white38)),
      ])),
      card(Row(children: [
        Expanded(child: Text('${t('shizuku')}: ${t(szKey)}', style: const TextStyle(fontSize: 13))),
        if (sz['alive'] == true && (sz['perm'] == 'ask' || sz['perm'] == 'denied'))
          TextButton(onPressed: () => ch.invokeMethod('shizukuRequest'), child: Text(t('sz_req'))),
      ])),
    ]);
  }

  @override
  Widget build(BuildContext context) {
    final pages = [
      dash(),
      AppsPage(lang: widget.lang),
      LogsPage(lang: widget.lang),
      SettingsPage(lang: widget.lang, setLang: widget.setLang),
    ];
    return Scaffold(
      appBar: AppBar(
        backgroundColor: Colors.black,
        centerTitle: true,
        title: const Text('AEGIS SHIELD', style: TextStyle(letterSpacing: 4, fontWeight: FontWeight.w300, fontSize: 16)),
      ),
      body: SafeArea(child: AnimatedSwitcher(duration: const Duration(milliseconds: 250), child: KeyedSubtree(key: ValueKey(tab), child: pages[tab]))),
      bottomNavigationBar: NavigationBar(
        backgroundColor: const Color(0xFF08080A),
        selectedIndex: tab,
        onDestinationSelected: (i) => setState(() => tab = i),
        destinations: [
          NavigationDestination(icon: const Icon(Icons.shield_outlined), label: t('home')),
          NavigationDestination(icon: const Icon(Icons.apps), label: t('apps')),
          NavigationDestination(icon: const Icon(Icons.list_alt), label: t('logs')),
          NavigationDestination(icon: const Icon(Icons.tune), label: t('set')),
        ],
      ),
    );
  }
}

class _Spark extends CustomPainter {
  final List<double> d;
  _Spark(this.d);
  @override
  void paint(Canvas c, Size z) {
    if (d.length < 2) return;
    final mx = max(1.0, d.reduce(max));
    final p = Path();
    for (var i = 0; i < d.length; i++) {
      final x = z.width * i / (d.length - 1);
      final y = z.height - (d[i] / mx) * (z.height - 4) - 2;
      if (i == 0) {
        p.moveTo(x, y);
      } else {
        p.lineTo(x, y);
      }
    }
    c.drawPath(p, Paint()..style = PaintingStyle.stroke..strokeWidth = 2..color = silver);
  }

  @override
  bool shouldRepaint(_Spark o) => true;
}

class AppsPage extends StatefulWidget {
  final String lang;
  const AppsPage({super.key, required this.lang});
  @override
  State<AppsPage> createState() => _AppsS();
}

class _AppsS extends State<AppsPage> {
  List<Map<String, dynamic>> apps = [];
  String q = '';
  String policy = 'block';
  bool loading = true;
  String t(String k) => tr(widget.lang, k);

  @override
  void initState() {
    super.initState();
    load();
  }

  Future<void> load() async {
    final p = await ch.invokeMethod('settings') as Map;
    final a = await ch.invokeMethod('apps') as List?;
    if (!mounted) return;
    setState(() {
      policy = p['policy'] as String;
      apps = (a ?? []).map((e) => Map<String, dynamic>.from(e as Map)).toList();
      loading = false;
    });
  }

  Widget sw(Map<String, dynamic> a, bool mobile) {
    final key = mobile ? 'mobile' : 'wifi';
    return Column(mainAxisSize: MainAxisSize.min, children: [
      Text(t(key), style: const TextStyle(fontSize: 10, color: Colors.white54)),
      Switch(
        value: a[key] == true,
        onChanged: (v) {
          setState(() => a[key] = v);
          ch.invokeMethod('setRule', {'pkg': a['pkg'], 'mobile': mobile, 'allowed': v});
        },
      ),
    ]);
  }

  @override
  Widget build(BuildContext context) {
    if (loading) return const Center(child: CircularProgressIndicator());
    final list = apps.where((a) => q.isEmpty || (a['label'] as String).toLowerCase().contains(q) || (a['pkg'] as String).contains(q)).toList();
    return Column(children: [
      Padding(
        padding: const EdgeInsets.fromLTRB(16, 4, 16, 0),
        child: TextField(
          decoration: InputDecoration(prefixIcon: const Icon(Icons.search), hintText: t('search'), isDense: true),
          onChanged: (v) => setState(() => q = v.toLowerCase()),
        ),
      ),
      Padding(
        padding: const EdgeInsets.all(12),
        child: Text('${t(policy == 'allow' ? 'pol_allow' : 'pol_block')}: ${t(policy == 'allow' ? 'pol_hint_allow' : 'pol_hint_block')}', style: const TextStyle(fontSize: 11, color: Colors.white60)),
      ),
      Expanded(
        child: ListView.builder(
          itemCount: list.length,
          itemBuilder: (c, i) {
            final a = list[i];
            return ListTile(
              dense: true,
              title: Text(a['label'] as String, maxLines: 1, overflow: TextOverflow.ellipsis),
              subtitle: Text(a['pkg'] as String, maxLines: 1, overflow: TextOverflow.ellipsis, style: const TextStyle(fontSize: 10)),
              trailing: Row(mainAxisSize: MainAxisSize.min, children: [sw(a, false), sw(a, true)]),
            );
          },
        ),
      ),
    ]);
  }
}

class LogsPage extends StatefulWidget {
  final String lang;
  const LogsPage({super.key, required this.lang});
  @override
  State<LogsPage> createState() => _LogsS();
}

class _LogsS extends State<LogsPage> {
  List logs = [];
  String t(String k) => tr(widget.lang, k);
  @override
  void initState() {
    super.initState();
    load();
  }

  Future<void> load() async {
    final l = await ch.invokeMethod('logs') as List?;
    if (mounted) setState(() => logs = l ?? []);
  }

  @override
  Widget build(BuildContext context) => Column(children: [
        Row(mainAxisAlignment: MainAxisAlignment.end, children: [
          TextButton(onPressed: load, child: Text(t('refresh'))),
          TextButton(onPressed: () async { await ch.invokeMethod('clearLogs'); load(); }, child: Text(t('clear'))),
        ]),
        Expanded(
          child: logs.isEmpty
              ? Center(child: Text(t('logs_empty'), style: const TextStyle(color: Colors.white38)))
              : ListView.builder(
                  itemCount: logs.length,
                  itemBuilder: (c, i) {
                    final e = logs[i] as Map;
                    final d = DateTime.fromMillisecondsSinceEpoch(e['ts'] as int).toString().substring(5, 19);
                    return ListTile(dense: true, title: Text('${e['kind']}  ${e['msg']}', style: const TextStyle(fontSize: 13)), subtitle: Text(d, style: const TextStyle(fontSize: 10)));
                  },
                ),
        ),
      ]);
}

class SettingsPage extends StatefulWidget {
  final String lang;
  final void Function(String) setLang;
  const SettingsPage({super.key, required this.lang, required this.setLang});
  @override
  State<SettingsPage> createState() => _SetS();
}

class _SetS extends State<SettingsPage> {
  Map<String, dynamic>? p;
  final doh = TextEditingController(), dot = TextEditingController(), url = TextEditingController();
  final cb = TextEditingController(), ca = TextEditingController(), wg = TextEditingController();
  String msg = '';
  bool wgOk = false;
  String t(String k) => tr(widget.lang, k);

  @override
  void initState() {
    super.initState();
    load();
  }

  Future<void> load() async {
    final m = Map<String, dynamic>.from(await ch.invokeMethod('settings') as Map);
    final st = await ch.invokeMethod('state') as Map;
    if (!mounted) return;
    setState(() {
      p = m;
      wgOk = st['wgConfigured'] == true;
      doh.text = m['dohUrl'];
      dot.text = m['dotHost'];
      url.text = m['listUrl'];
      cb.text = m['blockCustom'];
      ca.text = m['allowCustom'];
    });
  }

  void save(String k, dynamic v) {
    p![k] = v;
    ch.invokeMethod('setSettings', {k: v});
    setState(() {});
  }

  Widget field(TextEditingController c, String label, String key, {int lines = 1, bool live = false}) => Padding(
        padding: const EdgeInsets.only(bottom: 10),
        child: TextField(
          controller: c,
          minLines: lines,
          maxLines: lines,
          style: const TextStyle(fontSize: 13),
          decoration: InputDecoration(labelText: label, border: const OutlineInputBorder(), isDense: true),
          onChanged: live ? (v) => save(key, v) : null,
          onSubmitted: live ? null : (v) => save(key, v),
        ),
      );

  @override
  Widget build(BuildContext context) {
    if (p == null) return const Center(child: CircularProgressIndicator());
    return ListView(padding: const EdgeInsets.all(16), children: [
      Row(children: [
        Expanded(child: Text(t('language'))),
        SegmentedButton<String>(
          segments: const [ButtonSegment(value: 'en', label: Text('EN')), ButtonSegment(value: 'ar', label: Text('عربي'))],
          selected: {widget.lang},
          onSelectionChanged: (v) => widget.setLang(v.first),
        ),
      ]),
      const Divider(height: 28),
      Text(t('policy')),
      const SizedBox(height: 6),
      SegmentedButton<String>(
        segments: [ButtonSegment(value: 'block', label: Text(t('pol_block'))), ButtonSegment(value: 'allow', label: Text(t('pol_allow')))],
        selected: {p!['policy'] as String},
        onSelectionChanged: (v) => save('policy', v.first),
      ),
      SwitchListTile(contentPadding: EdgeInsets.zero, title: Text(t('kill')), subtitle: Text(t('kill_hint'), style: const TextStyle(fontSize: 11)), value: p!['kill'] == true, onChanged: (v) => save('kill', v)),
      SwitchListTile(contentPadding: EdgeInsets.zero, title: Text(t('logging')), value: p!['log'] == true, onChanged: (v) => save('log', v)),
      OutlinedButton(onPressed: () => ch.invokeMethod('vpnSettings'), child: Text(t('vpn_settings'))),
      const Divider(height: 28),
      Text(t('upstream')),
      const SizedBox(height: 6),
      SegmentedButton<String>(
        segments: const [ButtonSegment(value: 'doh', label: Text('DoH')), ButtonSegment(value: 'dot', label: Text('DoT'))],
        selected: {p!['up'] as String},
        onSelectionChanged: (v) => save('up', v.first),
      ),
      const SizedBox(height: 10),
      field(doh, t('doh_url'), 'dohUrl'),
      field(dot, t('dot_host'), 'dotHost'),
      field(url, t('list_url'), 'listUrl'),
      Row(children: [
        OutlinedButton(
          onPressed: () async {
            setState(() => msg = '...');
            final r = await ch.invokeMethod('updateList') as Map?;
            await load();
            if (mounted) setState(() => msg = r?['ok'] == true ? '${t('updated')}: ${r!['count']}' : '${t('failed')}: ${r?['err'] ?? ''}');
          },
          child: Text(t('list_update')),
        ),
        const SizedBox(width: 10),
        Expanded(child: Text(msg.isNotEmpty ? msg : '${t('list_info')}: ${p!['listCount']}  ${p!['listSha']}  ${p!['listDate']}', style: const TextStyle(fontSize: 11, color: Colors.white60))),
      ]),
      const SizedBox(height: 12),
      field(cb, t('custom_block'), 'blockCustom', lines: 3, live: true),
      field(ca, t('custom_allow'), 'allowCustom', lines: 3, live: true),
      const Divider(height: 28),
      Text('${t('wg_import')} - ${t(wgOk ? 'wg_yes' : 'wg_no')}'),
      const SizedBox(height: 4),
      Text(t('wg_hint'), style: const TextStyle(fontSize: 11, color: Colors.white60)),
      const SizedBox(height: 8),
      TextField(controller: wg, minLines: 4, maxLines: 6, obscureText: false, style: const TextStyle(fontSize: 11, fontFamily: 'monospace'), decoration: const InputDecoration(border: OutlineInputBorder(), isDense: true)),
      const SizedBox(height: 6),
      OutlinedButton(
        onPressed: () async {
          final r = await ch.invokeMethod('importWg', {'text': wg.text}) as Map?;
          if (r?['ok'] == true) wg.clear();
          if (mounted) setState(() { msg = r?['ok'] == true ? t('imported') : t('err_bad_config'); wgOk = wgOk || r?['ok'] == true; });
        },
        child: Text(t('wg_import_btn')),
      ),
      const SizedBox(height: 20),
      Text(t('limits'), style: const TextStyle(fontSize: 11, color: Colors.white38)),
    ]);
  }
}
