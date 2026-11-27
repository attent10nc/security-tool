"""Твики Windows: таблица настроек, применение, состояние, откат.

Перед каждой правкой старое значение пишется в %ProgramData%\\security-tool\\undo.jsonl (писать туда может только администратор).
Не трогаются: Defender, SmartScreen, обновления Windows, микрофон и камера. В брандмауэр попадает одно правило из «Номер Microsoft».
"""
import json, os, pathlib, uuid
import admin
from admin import q
from lang import t
try:
    import winreg
except ImportError:       # таблицы нужны и вне Windows: из них берутся политики браузеров
    winreg = None

HOSTS_FILE = pathlib.Path(os.environ.get("SystemRoot", r"C:\Windows"), r"System32\drivers\etc\hosts")
GROUPS = {}   # id: (название, подсказка, что делает, последствия, операции), тексты парами (ru, en)


def reg(path, **values):
    """reg("HKLM\\...", Имя=число или строка): по одной операции на значение."""
    hive, sub = path.split("\\", 1)
    return [("reg", hive, sub, n, "String" if isinstance(v, str) else "DWord", v) for n, v in values.items()]


def svc(*names):
    return [("svc", n) for n in names]


def task(path, *names):
    return [("task", path, n) for n in names]


P = r"HKLM\SOFTWARE\Policies"
PW = P + r"\Microsoft\Windows"
CU = r"HKCU\Software\Microsoft\Windows\CurrentVersion"
CHROMIUM = {"Chrome": P + r"\Google\Chrome", "Edge": P + r"\Microsoft\Edge", "Brave": P + r"\BraveSoftware\Brave",
            "Yandex": P + r"\YandexBrowser"}
FIREFOX = P + r"\Mozilla\Firefox"

GROUPS["telemetry"] = (
    ("Телеметрия", "Telemetry"), ("отключить всю метрику Windows и программ", "turn off all Windows and app metrics"),
    [("Windows: телеметрия, отчёты об ошибках, опросы, сбор ввода и речи",
      "Windows: telemetry, error reports, surveys, typing and speech collection"),
     ("Службы и задачи планировщика, которые собирают и отправляют данные", "Services and scheduled tasks that collect and send data"),
     ("Office, NVIDIA, Chrome, Edge, Brave, Яндекс, Firefox, VS Code, .NET, PowerShell",
      "Office, NVIDIA, Chrome, Edge, Brave, Yandex, Firefox, VS Code, .NET, PowerShell")],
    [("Пропадут облачный голосовой ввод и отправка отчётов о сбоях", "Cloud voice typing and crash reports stop working"),
     ("На Windows Home и Pro обязательный минимум данных политикой до нуля не убрать",
      "On Windows Home and Pro a policy cannot cut the required minimum to zero")],
    reg(PW + r"\DataCollection", AllowTelemetry=0, AllowDeviceNameInTelemetry=0, DoNotShowFeedbackNotifications=1,
        DisableOneSettingsDownloads=1, LimitDiagnosticLogCollection=1, LimitDumpCollection=1,
        DisableTelemetryOptInChangeNotification=1, MicrosoftEdgeDataOptIn=0)
    + reg(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection", AllowTelemetry=0)
    + reg(PW + r"\DataCollection", AllowDesktopAnalyticsProcessing=0, AllowWUfBCloudProcessing=0, AllowUpdateComplianceProcessing=0,
          AllowCommercialDataPipeline=0)
    + reg(P + r"\Microsoft\InputPersonalization", AllowInputPersonalization=0)
    + reg(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\TextInput", AllowLinguisticDataCollection=0)
    + reg(P + r"\Microsoft\VisualStudio\IntelliCode", DisableRemoteAnalysis=1)
    + reg(r"HKCU\Software\Microsoft\Office\16.0\Common\ClientTelemetry", DisableTelemetry=1, VerboseLogging=0)
    + reg(PW + r"\PreviewBuilds", EnableExperimentation=0, EnableConfigFlighting=0)
    + reg(PW + r"\AppCompat", AITEnable=0, DisableInventory=1, DisableUAR=1)
    + reg(P + r"\Microsoft\SQMClient\Windows", CEIPEnable=0)
    + reg(PW + r"\Windows Error Reporting", Disabled=1, DontSendAdditionalData=1)
    + reg(r"HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting", Disabled=1)
    + reg(PW + r"\HandwritingErrorReports", PreventHandwritingErrorReports=1)
    + reg(PW + r"\TabletPC", PreventHandwritingDataSharing=1)
    + reg(r"HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger\AutoLogger-Diagtrack-Listener", Start=0)
    + reg(r"HKCU\Software\Microsoft\Siuf\Rules", NumberOfSIUFInPeriod=0)
    + reg(r"HKCU\Software\Microsoft\InputPersonalization", RestrictImplicitInkCollection=1, RestrictImplicitTextCollection=1)
    + reg(r"HKCU\Software\Microsoft\InputPersonalization\TrainedDataStore", HarvestContacts=0)
    + reg(r"HKCU\Software\Microsoft\Personalization\Settings", AcceptedPrivacyPolicy=0)
    + reg(r"HKCU\Software\Microsoft\Input\TIPC", Enabled=0)
    + reg(r"HKCU\Software\Microsoft\Speech_OneCore\Settings\OnlineSpeechPrivacy", HasAccepted=0)
    + reg(P + r"\Microsoft\Speech", AllowSpeechModelUpdate=0)
    + reg(r"HKCU\Software\Policies\Microsoft\office\common\clienttelemetry", SendTelemetry=3)
    + reg(r"HKCU\Software\Policies\Microsoft\office\16.0\osm", EnableLogging=0, EnableUpload=0)
    + reg(r"HKCU\Software\Policies\Microsoft\office\16.0\common\feedback", Enabled=0, IncludeEmail=0)
    + reg(r"HKLM\SOFTWARE\NVIDIA Corporation\NvControlPanel2\Client", OptInOrOutPreference=0)
    + reg(P + r"\Microsoft\VSCode", TelemetryLevel="off")
    + reg(P + r"\Microsoft\VisualStudio\SQM", OptIn=0)
    + reg(CHROMIUM["Edge"], DiagnosticData=0, UserFeedbackAllowed=0)
    + reg(CHROMIUM["Chrome"], MetricsReportingEnabled=0, UserFeedbackAllowed=0)
    + reg(CHROMIUM["Yandex"], MetricsReportingEnabled=0)
    + reg(CHROMIUM["Brave"], BraveP3AEnabled=0, BraveStatsPingEnabled=0, BraveWebDiscoveryEnabled=0)
    + reg(FIREFOX, DisableTelemetry=1, DisableFirefoxStudies=1, DisableDefaultBrowserAgent=1, DisableFeedbackCommands=1)
    # DO_NOT_TRACK не ставится намеренно: вместе с метрикой он отключает функции у части консольных программ.
    + reg(r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment", DOTNET_CLI_TELEMETRY_OPTOUT="1",
          POWERSHELL_TELEMETRY_OPTOUT="1", NEXT_TELEMETRY_DISABLED="1", GATSBY_TELEMETRY_DISABLED="1",
          VCPKG_DISABLE_METRICS="1", SAM_CLI_TELEMETRY="0", AZURE_CORE_COLLECT_TELEMETRY="0")
    + svc("diagsvc", "wercplsupport", "DiagTrack", "dmwappushservice", "diagnosticshub.standardcollector.service", "WerSvc", "NvTelemetryContainer",
          "ESRV_SVC_QUEENCREEK", "SystemUsageReportSvc_QUEENCREEK", "Intel(R) SUR QC SAM")
    + task("\\Microsoft\\Windows\\Application Experience\\", "Microsoft Compatibility Appraiser*", "ProgramDataUpdater", "MareBackup",
           "AitAgent", "StartupAppTask", "PcaPatchDbTask", "SdbinstMergeDbTask")
    + task("\\Microsoft\\Windows\\Autochk\\", "Proxy")
    + task("\\Microsoft\\Windows\\Customer Experience Improvement Program\\", "*")
    + task("\\Microsoft\\Windows\\DiskDiagnostic\\", "Microsoft-Windows-DiskDiagnosticDataCollector")
    + task("\\Microsoft\\Windows\\Feedback\\Siuf\\", "*")
    + task("\\Microsoft\\Windows\\Windows Error Reporting\\", "QueueReporting")
    + task("\\Microsoft\\Windows\\PI\\", "Sqm-Tasks")
    + task("\\Microsoft\\Windows\\Device Information\\", "*")
    + task("\\Microsoft\\Office\\", "OfficeTelemetry*")
    + task("\\Mozilla\\", "Firefox Default Browser Agent*")
    + task("\\", "NvTm*"))

GROUPS["internet"] = (
    ("Интернет", "Internet"), ("максимальная конфиденциальность в сети", "maximum online privacy"),
    [("Шифрованный DNS для Windows и браузеров: провайдер не видит запросы имён",
      "Encrypted DNS for Windows and browsers: the provider cannot read your lookups"),
     ("Quad9, Cloudflare, AdGuard: ставятся только отвечающие серверы, при сбое DNS сразу возвращается",
      "Quad9, Cloudflare, AdGuard: only servers that answer are used, a failed DNS is restored at once"),
     ("Браузеры: без чужих cookie, рекламных тем, предзагрузки и отправки введённого, HTTPS по умолчанию",
      "Browsers: no third-party cookies, ad topics, preloading or sending what you type, HTTPS first"),
     ("WebRTC не выдаёт локальный IP и адреса других сетевых карт", "WebRTC does not reveal the local IP or other network cards"),
     ("Случайный MAC в Wi-Fi, без утечек DNS мимо VPN, без Teredo и 6to4", "Random Wi-Fi MAC, no DNS leaks past a VPN, no Teredo or 6to4")],
    [("В браузерах появится «управляется организацией», подсказки поиска пропадут",
      "Browsers will say \"managed by your organization\", search suggestions disappear"),
     ("Вход на некоторые сайты через чужие cookie может потребовать исключения", "Some sites that sign in with third-party cookies may need an exception"),
     ("Роутер с привязкой по MAC увидит новое устройство", "A router with MAC binding will see a new device"),
     ("IP от сайтов скрывает только VPN или Tor, этот пункт его не меняет", "Only a VPN or Tor hides your IP from sites, this item does not change it")],
    [op for b in CHROMIUM.values() for op in reg(
        b, BlockThirdPartyCookies=1, EncryptedClientHelloEnabled=1, NetworkPredictionOptions=2, SearchSuggestEnabled=0,
        SpellCheckServiceEnabled=0, AlternateErrorPagesEnabled=0, UrlKeyedAnonymizedDataCollectionEnabled=0,
        SafeBrowsingExtendedReportingEnabled=0, DefaultGeolocationSetting=2, PrivacySandboxPromptEnabled=0,
        PrivacySandboxAdTopicsEnabled=0, PrivacySandboxSiteEnabledAdsEnabled=0, PrivacySandboxAdMeasurementEnabled=0,
        HttpsOnlyMode="force_balanced_enabled", WebRtcIPHandling="default_public_interface_only")]
    + reg(CHROMIUM["Edge"], TrackingPrevention=3, ConfigureDoNotTrack=1, PersonalizationReportingEnabled=0,
          ResolveNavigationErrorsUseWebService=0, EdgeShoppingAssistantEnabled=0)
    + reg(FIREFOX, NetworkPrediction=0, SearchSuggestEnabled=0, HttpsOnlyMode="enabled")
    + reg(FIREFOX + r"\EnableTrackingProtection", Value=1, Cryptomining=1, Fingerprinting=1, EmailTracking=1)
    + reg(FIREFOX + r"\Cookies", Behavior="reject-tracker-and-partition-foreign")
    + reg(FIREFOX + r"\FirefoxSuggest", WebSuggestions=0, SponsoredSuggestions=0, ImproveSuggest=0)
    + reg(P + r"\Microsoft\Windows NT\DNSClient", DisableSmartNameResolution=1)
    + reg(PW + r"\TCPIP\v6Transition", Teredo_State="Disabled", **{"6to4_State": "Disabled", "ISATAP_State": "Disabled"})
    + reg(r"HKLM\SOFTWARE\Microsoft\WcmSvc\wifinetworkmanager\config", AutoConnectAllowedOEM=0)
    + reg(r"HKCU\Control Panel\International\User Profile", HttpAcceptLanguageOptOut=1)
    + [("ps", "SetWifiRandom"), ("ps", "SetDns")])

# Домены Microsoft сюда не входят: Defender считает такую правку hosts взломом и отменяет её.
TRACKERS = sorted(set("""
www.google-analytics.com google-analytics.com ssl.google-analytics.com www.googletagmanager.com googletagmanager.com
www.googletagservices.com stats.g.doubleclick.net ad.doubleclick.net googleads.g.doubleclick.net cm.g.doubleclick.net
securepubads.g.doubleclick.net pagead2.googlesyndication.com tpc.googlesyndication.com www.googleadservices.com
app-measurement.com mc.yandex.ru mc.yandex.com mc.webvisor.org mc.webvisor.com an.yandex.ru adfstat.yandex.ru
top-fwz1.mail.ru counter.yadro.ru rs.mail.ru www.tns-counter.ru counter.rambler.ru ad.mail.ru privacy-cs.mail.ru
connect.facebook.net pixel.facebook.com an.facebook.com analytics.tiktok.com analytics-sg.tiktok.com
analytics.twitter.com static.ads-twitter.com px.ads.linkedin.com snap.licdn.com tr.snapchat.com ct.pinterest.com alb.reddit.com
static.hotjar.com script.hotjar.com vars.hotjar.com api.mixpanel.com api-js.mixpanel.com cdn.mxpnl.com
api.amplitude.com api2.amplitude.com cdn.amplitude.com cdn.segment.com api.segment.io heapanalytics.com cdn.heapanalytics.com
rs.fullstory.com edge.fullstory.com cdn.mouseflow.com cdn.luckyorange.com script.crazyegg.com sb.scorecardresearch.com
b.scorecardresearch.com pixel.quantserve.com secure.quantserve.com static.criteo.net bidder.criteo.com sslwidget.criteo.com
cdn.taboola.com trc.taboola.com widgets.outbrain.com ib.adnxs.com acdn.adnxs.com fastlane.rubiconproject.com
ads.pubmatic.com hbopenbid.pubmatic.com us-u.openx.net match.adsrvr.org insight.adsrvr.org tags.bluekai.com dpm.demdex.net
cdn.branch.io api2.branch.io app.adjust.com t.appsflyer.com events.appsflyer.com
c.amazon-adsystem.com s.amazon-adsystem.com aax.amazon-adsystem.com
region1.google-analytics.com region1.analytics.google.com adservice.google.com adservice.google.ru partner.googleadservices.com
static.doubleclick.net ade.googlesyndication.com s0.2mdn.net beacons.gvt2.com beacons.gcp.gvt2.com
yandexadexchange.net bs.yandex.ru yabs.yandex.ru matchid.adfox.yandex.ru ads.adfox.ru banners.adfox.ru report.appmetrica.yandex.net
startup.mobile.yandex.net hit.hotlog.ru st.top100.ru kraken.rambler.ru sync.1dmp.io openstat.net
ads-api.twitter.com dc.ads.linkedin.com sc-static.net events.redditmedia.com sp.analytics.yahoo.com ads.yahoo.com pixel.advertising.com
rec.smartlook.com web-sdk.smartlook.com cdn.inspectlet.com hn.inspectlet.com cdn.logrocket.io r.lr-ingest.io static.getclicky.com
in.getclicky.com c.statcounter.com secure.statcounter.com static.chartbeat.com ping.chartbeat.net mab.chartbeat.com cdn.parsely.com
cdn.permutive.com cdn.krxd.net beacon.krxd.net collect.tealiumiq.com logx.optimizely.com data.pendo.io bam.nr-data.net
browser-intake-datadoghq.com x.bidswitch.net ssum-sec.casalemedia.com dsum-sec.casalemedia.com htlb.casalemedia.com as-sec.casalemedia.com
btlr.sharethrough.com prg.smartadserver.com ap.lijit.com ssc.33across.com eb2.3lift.com tlx.3lift.com a.teads.tv t.teads.tv sync.teads.tv
search.spotxchange.com contextual.media.net g2.gumgum.com ads.yieldmo.com apex.go.sonobi.com idsync.rlcdn.com api.rlcdn.com d.agkn.com
aa.agkn.com pixel.tapad.com bcp.crwdcntrl.net sync.crwdcntrl.net tags.crwdcntrl.net loadm.exelator.com load77.exelator.com ps.eyeota.net
pixel.mathtag.com sync.mathtag.com d.turn.com ad.turn.com p.rfihub.com track.adform.net a1.adform.net cm.adform.net d.adroll.com s.adroll.com
tr.outbrain.com amplify.outbrain.com log.outbrain.com servicer.mgid.com c.mgid.com jsc.mgid.com c1.popads.net serve.popads.net
trends.revcontent.com gum.criteo.com dis.criteo.com dynamic.criteo.com aax-eu.amazon-adsystem.com z.moatads.com px.moatads.com
cdn.doubleverify.com tps.doubleverify.com pixel.adsafeprotected.com static.adsafeprotected.com
config.unityads.unity3d.com publisher-config.unityads.unity3d.com cdp.cloud.unity3d.com api.gameanalytics.com rubick.gameanalytics.com
d.applovin.com rt.applovin.com ms.applovin.com init.supersonicads.com outcome-ssp.supersonicads.com ads.api.vungle.com events.api.vungle.com
data.flurry.com control.kochava.com sdk-api-v1.singular.net s2s.adjust.com view.adjust.com launches.appsflyer.com conversions.appsflyer.com
inapps.appsflyer.com metrics.apple.com iadsdk.apple.com telemetry.gfe.nvidia.com events.gfe.nvidia.com telemetry.nvidia.com
incoming.telemetry.mozilla.org p3a.brave.com sstats.adobe.com cc-api-data.adobe.io
""".split()))

GROUPS["trackers"] = (
    ("Трекеры", "Trackers"), ("закрыть счётчики и рекламные сети для всех программ", "block counters and ad networks for every app"),
    [(f"{len(TRACKERS)} доменов в файле hosts: Google Analytics, Метрика, пиксели соцсетей, рекламные сети",
      f"{len(TRACKERS)} domains in the hosts file: Google Analytics, Yandex Metrica, social pixels, ad networks"),
     ("Работает во всех браузерах и программах сразу, твои строки в hosts остаются", "Works in all browsers and apps at once, your own hosts lines stay")],
    [("Переходы по рекламным ссылкам в поиске могут не открываться", "Ad links in search results may not open")],
    [("hosts",)])

GROUPS["ads"] = (
    ("Реклама", "Ads"), ("рекламный ID, советы и навязанные приложения", "advertising ID, tips and pushed apps"),
    [("Рекламный идентификатор и персонализация по данным диагностики", "Advertising ID and personalization from diagnostic data"),
     ("Советы и реклама в «Пуске», параметрах, на экране блокировки, автоустановка приложений",
      "Tips and ads in Start, Settings and the lock screen, automatic app installs")],
    [("«Пуск» перестанет показывать рекомендации и часто используемые программы", "Start stops showing recommendations and most used apps")],
    reg(CU + r"\AdvertisingInfo", Enabled=0)
    + reg(PW + r"\AdvertisingInfo", DisabledByGroupPolicy=1)
    + reg(CU + r"\Privacy", TailoredExperiencesWithDiagnosticDataEnabled=0)
    + reg(PW + r"\CloudContent", DisableWindowsConsumerFeatures=1, DisableSoftLanding=1, DisableCloudOptimizedContent=1,
          DisableConsumerAccountStateContent=1)
    + reg(CU + r"\ContentDeliveryManager", SilentInstalledAppsEnabled=0, SystemPaneSuggestionsEnabled=0, SoftLandingEnabled=0,
          PreInstalledAppsEnabled=0, OemPreInstalledAppsEnabled=0, RotatingLockScreenOverlayEnabled=0,
          **{f"SubscribedContent-{n}Enabled": 0 for n in (310093, 338387, 338388, 338389, 338393, 353694, 353696, 353698)})
    + reg(CU + r"\Explorer\Advanced", ShowSyncProviderNotifications=0, Start_IrisRecommendations=0, Start_TrackProgs=0,
          Start_AccountNotifications=0)
    + reg(CU + r"\UserProfileEngagement", ScoobeSystemSettingEnabled=0)
    + reg(CU + r"\SystemSettings\AccountNotifications", EnableAccountNotifications=0))

GROUPS["ai"] = (
    ("ИИ и поиск", "AI and search"), ("Copilot, Recall, Bing в «Пуске», журнал действий", "Copilot, Recall, Bing in Start, activity history"),
    [("Copilot, Recall (снимки экрана), Click to Do, ИИ в Блокноте, Paint, Edge и Chrome",
      "Copilot, Recall (screen snapshots), Click to Do, AI in Notepad, Paint, Edge and Chrome"),
     ("Поиск «Пуска» только по компьютеру, без Bing и облака", "Start searches only this computer, no Bing and no cloud"),
     ("Журнал действий и общий буфер обмена между устройствами", "Activity history and the clipboard shared between devices")],
    [("В поиске «Пуска» не будет ответов из интернета, Win+V работает как раньше", "Start search gives no web answers, Win+V keeps working")],
    reg(PW + r"\WindowsCopilot", TurnOffWindowsCopilot=1)
    + reg(r"HKCU\Software\Policies\Microsoft\Windows\WindowsCopilot", TurnOffWindowsCopilot=1)
    + reg(PW + r"\WindowsAI", DisableAIDataAnalysis=1, AllowRecallEnablement=0, DisableClickToDo=1)
    + reg(r"HKCU\Software\Policies\Microsoft\Windows\WindowsAI", DisableAIDataAnalysis=1)
    + reg(CU + r"\Explorer\Advanced", ShowCopilotButton=0)
    + reg(CHROMIUM["Edge"], HubsSidebarEnabled=0, CopilotPageContext=0, StandaloneHubsSidebarEnabled=0, Microsoft365CopilotChatIconEnabled=0,
          CopilotAddressBarSuggestionsEnabled=0, CopilotNewTabPageEnabled=0, NewTabPageBingChatEnabled=0, AllowBrowsingWithCopilot=0,
          EdgeEntraCopilotPageContext=0, ShareBrowsingHistoryWithCopilotSearchAllowed=0, GenAILocalFoundationalModelSettings=1,
          BuiltInAIAPIsEnabled=0, ComposeInlineEnabled=0, EdgeHistoryAISearchEnabled=0, AIGenThemesEnabled=0, TabServicesEnabled=0)
    + reg(PW + r"\WindowsAI", DisableSettingsAgent=1, AllowRecallExport=0)
    + reg(r"HKCU\Software\Policies\Microsoft\Windows\WindowsAI", DisableRecallDataProviders=1)
    + reg(PW + r"\AppPrivacy", LetAppsAccessSystemAIModels=2)
    + reg(PW + r"\Windows Search", AllowCortanaAboveLock=0, AllowIndexingEncryptedStoresOrItems=0, AllowSearchToUseLocation=0,
          ConnectedSearchUseWebOverMeteredConnections=0, ConnectedSearchPrivacy=3, PreventRemoteQueries=1)
    + reg(CU + r"\Search", HistoryViewEnabled=0, DeviceHistoryEnabled=0)
    + reg(CU + r"\SearchSettings", IsGlobalWebSearchProviderToggleEnabled=0)
    + reg(r"HKCU\Software\Microsoft\Speech_OneCore\Preferences", VoiceActivationOn=0, VoiceActivationEnableAboveLockscreen=0, ModelDownloadAllowed=0)
    + reg(CHROMIUM["Chrome"], GenAiDefaultSettings=2)
    + reg(P + r"\WindowsNotepad", DisableAIFeatures=1)
    + reg(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Paint", DisableCocreator=1, DisableGenerativeFill=1,
          DisableImageCreator=1)
    + reg(r"HKCU\Software\Policies\Microsoft\Windows\Explorer", DisableSearchBoxSuggestions=1)
    + reg(CU + r"\Search", BingSearchEnabled=0, CortanaConsent=0)
    + reg(CU + r"\SearchSettings", IsDynamicSearchBoxEnabled=0, IsMSACloudSearchEnabled=0, IsAADCloudSearchEnabled=0,
          IsDeviceSearchHistoryEnabled=0)
    + reg(PW + r"\Windows Search", AllowCortana=0, DisableWebSearch=1, ConnectedSearchUseWeb=0, AllowCloudSearch=0,
          EnableDynamicContentInWSB=0)
    + reg(PW + r"\System", EnableActivityFeed=0, PublishUserActivities=0, UploadUserActivities=0, AllowCrossDeviceClipboard=0))

CONSENT = r"\CapabilityAccessManager\ConsentStore"
GROUPS["access"] = (
    ("Доступ приложений", "App access"), ("геолокация, контакты, почта, синхронизация", "location, contacts, mail, sync"),
    [("Запрет приложениям на геолокацию, контакты, календарь, почту, звонки, сообщения, данные аккаунта, диагностику",
      "Apps lose access to location, contacts, calendar, mail, calls, messages, account data and diagnostics"),
     ("Синхронизация настроек с аккаунтом Microsoft выключена", "Settings sync with the Microsoft account is off")],
    [("Погода и карты не узнают место, микрофон и камера не трогаются", "Weather and maps do not know your place, microphone and camera are untouched")],
    [op for cap in ("location", "userAccountInformation", "contacts", "appointments", "phoneCall", "phoneCallHistory", "email",
                    "userDataTasks", "chat", "bluetoothSync", "appDiagnostics", "userNotificationListener", "activity")
     for op in reg(CU + CONSENT + "\\" + cap, Value="Deny")]
    + reg(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion" + CONSENT + r"\location", Value="Deny")
    + reg(PW + r"\LocationAndSensors", DisableLocation=1, DisableLocationScripting=1)
    + reg(PW + r"\LocationAndSensors", DisableWindowsLocationProvider=1)
    + reg(PW + r"\Personalization", NoLockScreenCamera=1)
    + reg(PW + r"\AppPrivacy", **{"LetAppsAccess" + n: 2 for n in (
        "Location", "CallHistory", "Contacts", "Calendar", "Email", "Messaging", "TrustedDevices", "AccountInfo", "Phone", "Tasks",
        "Motion", "GazeInput", "HumanPresence")}, LetAppsSyncWithDevices=2)
    + reg(r"HKCU\Software\Microsoft\Speech_OneCore\Settings\VoiceActivation\UserPreferenceForAllApps", AgentActivationEnabled=0,
          AgentActivationOnLockScreenEnabled=0)
    + reg(PW + r"\SettingSync", EnableWindowsBackup=0, **{f"Disable{n}SettingSync{x}": v for n in (
        "Application", "AppSync", "Credentials", "DesktopTheme", "Personalization", "StartLayout", "WebBrowser", "Windows")
        for x, v in (("", 2), ("UserOverride", 1))})
    + reg(PW + r"\AppPrivacy", LetAppsActivateWithVoice=2, LetAppsActivateWithVoiceAboveLock=2, LetAppsGetDiagnosticInfo=2)
    + reg(PW + r"\SettingSync", DisableSettingSync=2, DisableSettingSyncUserOverride=1))

GROUPS["lan"] = (
    ("Локальная сеть", "Local network"), ("не светить компьютер соседям по сети", "hide the computer from network neighbours"),
    [("LLMNR, mDNS и NetBIOS не объявляют имя компьютера, автопоиск прокси выключен",
      "LLMNR, mDNS and NetBIOS stop announcing the computer, proxy auto-detect is off"),
     ("UPnP, SSDP, WS-Discovery, проекция на этот экран и одноранговая сеть выключены",
      "UPnP, SSDP, WS-Discovery, projecting to this screen and peer networking are off"),
     ("Обновления не раздаются соседям, удалённый помощник, удалённый реестр, SMB1 и обмен с устройствами рядом закрыты",
      "Updates are not shared with neighbours; remote assistance, remote registry, SMB1 and nearby sharing are closed")],
    [("Принтер или Chromecast могут пропасть из поиска, старые сетевые диски не откроются по имени",
      "A printer or Chromecast may vanish from search, old network drives will not open by name")],
    reg(P + r"\Microsoft\Windows NT\DNSClient", EnableMulticast=0)
    + reg(r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters", EnableMDNS=0)
    + reg(CU + r"\Internet Settings", AutoDetect=0)
    + reg(PW + r"\DeliveryOptimization", DODownloadMode=0)
    + reg(PW + r"\LLTD", EnableLLTDIO=0, EnableRspndr=0)
    + reg(r"HKLM\SYSTEM\CurrentControlSet\Control\Remote Assistance", fAllowToGetHelp=0, fAllowFullControl=0)
    + reg(r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", AutoShareWks=0)
    + reg(r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", SMB1=0)
    + reg(CU + r"\CDP", NearShareChannelUserAuthzPolicy=0, CdpSessionUserAuthzPolicy=0)
    + svc("RemoteRegistry", "SSDPSRV", "upnphost", "FDResPub", "fdPHost", "WMPNetworkSvc")
    + reg(P + r"\Microsoft\Peernet", Disabled=1)
    + reg(PW + r"\Connect", AllowProjectionToPC=0)
    + [("ps", "SetNetbios")])

GROUPS["browser"] = (
    ("Браузеры", "Browsers"), ("меньше отпечатка, синхронизации и лишних датчиков", "smaller fingerprint, no sync, no extra sensors"),
    [("Сайты не видят датчики, USB, Bluetooth, COM-порты и список шрифтов, не просят уведомления",
      "Sites cannot see sensors, USB, Bluetooth, serial ports or your fonts and cannot ask for notifications"),
     ("Синхронизация, перевод через сервер, поиск по картинке, фоновая работа и автозаполнение адресов и карт выключены",
      "Sync, server translation, image search, background work and address or card autofill are off"),
     ("Хранилище сайтов разделено, TLS не ниже 1.2, постквантовый обмен ключами", "Site storage is partitioned, TLS 1.2 or newer, post-quantum key exchange"),
     ("Firefox и Brave: меньше отпечаток, чистка ссылок, без аккаунта, спонсоров и опросов",
      "Firefox and Brave: smaller fingerprint, link cleaning, no account, sponsors or surveys")],
    [("Закладки и пароли перестанут синхронизироваться, на этом компьютере они остаются",
      "Bookmarks and passwords stop syncing, they stay on this computer"),
     ("Прошивка устройств с сайта, перевод страниц и трансляция на телевизор не заработают", "Device flashing from a site, page translation and casting stop working")],
    [op for b in CHROMIUM.values() for op in reg(
        b, SyncDisabled=1, BackgroundModeEnabled=0, TranslateEnabled=0, EnableMediaRouter=0, AutofillAddressEnabled=0,
        AutofillCreditCardEnabled=0, PaymentMethodQueryEnabled=0, SharedClipboardEnabled=0, LensRegionSearchEnabled=0,
        AccessibilityImageLabelsEnabled=0, DefaultNotificationsSetting=2, DefaultSensorsSetting=2, DefaultWebUsbGuardSetting=2,
        DefaultWebBluetoothGuardSetting=2, DefaultSerialGuardSetting=2, DefaultWebHidGuardSetting=2, DefaultLocalFontsSetting=2,
        DefaultThirdPartyStoragePartitioningSetting=1, WebRtcEventLogCollectionAllowed=0, WebRtcTextLogCollectionAllowed=0,
        PostQuantumKeyAgreementEnabled=1, SSLVersionMin="tls1.2")]
    + reg(CHROMIUM["Chrome"], PromotionsEnabled=0, FeedbackSurveysEnabled=0, LensOverlaySettings=1, SearchContentSharingSettings=1,
          HelpMeWriteSettings=2, TabCompareSettings=2, HistorySearchSettings=2, GeminiSettings=1)
    + reg(CHROMIUM["Edge"], StartupBoostEnabled=0, WebWidgetAllowed=0, SpotlightExperiencesAndRecommendationsEnabled=0,
          ShowRecommendationsEnabled=0, TextPredictionEnabled=0, MicrosoftEditorProofingEnabled=0, MicrosoftEditorSynonymsEnabled=0,
          QuickSearchShowMiniMenu=0, VisualSearchEnabled=0, NewTabPageContentEnabled=0, EdgeWalletCheckoutEnabled=0,
          InAppSupportEnabled=0, SearchForImageEnabled=0, RelatedMatchesCloudServiceEnabled=0, Edge3PSerpTelemetryEnabled=0,
          AddressBarMicrosoftSearchInBingProviderEnabled=0)
    + reg(CHROMIUM["Brave"], DefaultBraveFingerprintingV2Setting=3, BraveRewardsDisabled=1, BraveWalletDisabled=1, BraveNewsDisabled=1,
          BraveAIChatEnabled=0, BraveDeAmpEnabled=1, BraveDebouncingEnabled=1, BraveGlobalPrivacyControlEnabled=1,
          BraveReduceLanguageEnabled=1, BraveTrackingQueryParametersFilteringEnabled=1)
    + reg(FIREFOX, DisableFirefoxAccounts=1, DisablePocket=1, PostQuantumKeyAgreementEnabled=1, SSLVersionMin="tls1.2",
          AutofillAddressEnabled=0, AutofillCreditCardEnabled=0,
          # Этих настроек нет среди обычных политик: Firefox читает их одной строкой JSON.
          Preferences=json.dumps({n: {"Value": v, "Status": "locked"} for n, v in {
              "media.peerconnection.ice.default_address_only": True, "media.peerconnection.ice.no_host": True,
              "media.peerconnection.ice.proxy_only_if_behind_proxy": True, "network.http.referer.XOriginTrimmingPolicy": 2,
              "network.dns.disablePrefetch": True, "network.predictor.enabled": False, "browser.send_pings": False,
              "dom.battery.enabled": False, "dom.private-attribution.submission.enabled": False, "geo.enabled": False}.items()}))
    + reg(FIREFOX + r"\UserMessaging", ExtensionRecommendations=0, FeatureRecommendations=0, UrlbarInterventions=0, MoreFromMozilla=0)
    + reg(FIREFOX + r"\Permissions\Location", BlockNewRequests=1)
    + reg(FIREFOX + r"\Permissions\Notifications", BlockNewRequests=1)
    + reg(FIREFOX + r"\Permissions\VirtualReality", BlockNewRequests=1)
    + reg(FIREFOX + r"\FirefoxHome", SponsoredTopSites=0, SponsoredPocket=0, Pocket=0))

SCHANNEL = r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL"
LSA = r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa"
LANMAN = r"HKLM\SYSTEM\CurrentControlSet\Services\Lanman"
GROUPS["crypto"] = (
    ("Шифрование", "Encryption"), ("только сильные протоколы и ключи во всей Windows", "only strong protocols and keys across Windows"),
    [("SSL 2, SSL 3, TLS 1.0 и 1.1, RC4, DES, 3DES и пустой шифр запрещены, TLS 1.2 и 1.3 включены",
      "SSL 2, SSL 3, TLS 1.0 and 1.1, RC4, DES, 3DES and the null cipher are banned, TLS 1.2 and 1.3 are on"),
     ("Программы на .NET и WinHTTP берут сильные протоколы, ключи обмена от 2048 бит", ".NET and WinHTTP apps use strong protocols, exchange keys from 2048 bits"),
     ("Общие папки: подпись и шифрование, без гостя. Вход в сеть только NTLMv2, Kerberos только AES",
      "Shared folders: signed and encrypted, no guest. Network sign-in by NTLMv2 only, Kerberos by AES only"),
     ("Удалённый стол с шифрованием, файл подкачки шифруется и стирается при выключении, новый BitLocker будет XTS-AES 256",
      "Encrypted remote desktop, page file is encrypted and wiped at shutdown, new BitLocker drives use XTS-AES 256")],
    [("Старые сайты, программы, принтеры и сетевые диски без TLS 1.2 или с гостевым входом перестанут открываться",
      "Old sites, apps, printers and network drives without TLS 1.2 or with guest sign-in stop working"),
     ("Выключение компьютера станет дольше: стирается файл подкачки", "Shutdown takes longer: the page file is wiped"),
     ("BitLocker сам не включается: сначала сохрани ключ восстановления", "BitLocker is not turned on for you: save the recovery key first")],
    [op for side in ("Client", "Server") for p, on in (("SSL 2.0", 0), ("SSL 3.0", 0), ("TLS 1.0", 0), ("TLS 1.1", 0), ("TLS 1.2", 1), ("TLS 1.3", 1))
     for op in reg(rf"{SCHANNEL}\Protocols\{p}\{side}", Enabled=on, DisabledByDefault=1 - on)]
    + [op for c in ("NULL", "DES 56/56", "RC2 40/128", "RC2 56/128", "RC2 128/128", "RC4 40/128", "RC4 56/128", "RC4 64/128", "RC4 128/128",
                    "Triple DES 168") for op in reg(rf"{SCHANNEL}\Ciphers\{c}", Enabled=0)]
    + reg(SCHANNEL, AllowInsecureRenegoClients=0, AllowInsecureRenegoServers=0, UseScsvForTls=1)
    + [op for side in ("Client", "Service") for op in reg(PW + r"\WinRM" + "\\" + side, AllowBasic=0, AllowUnencryptedTraffic=0)]
    + [op for k in ("Diffie-Hellman", "PKCS") for op in reg(rf"{SCHANNEL}\KeyExchangeAlgorithms\{k}", ClientMinKeyBitLength=2048)]
    + reg(SCHANNEL + r"\KeyExchangeAlgorithms\Diffie-Hellman", ServerMinKeyBitLength=2048)
    + [op for base in (r"HKLM\SOFTWARE\Microsoft\.NETFramework", r"HKLM\SOFTWARE\WOW6432Node\Microsoft\.NETFramework")
       for v in ("v2.0.50727", "v4.0.30319") for op in reg(rf"{base}\{v}", SchUseStrongCrypto=1, SystemDefaultTlsVersions=1)]
    + reg(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp", DefaultSecureProtocols=0x2800)
    + reg(r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp", DefaultSecureProtocols=0x2800)
    + reg(CU + r"\Internet Settings", SecureProtocols=0x2800, CertificateRevocation=1)
    + reg(LANMAN + r"Server\Parameters", RequireSecuritySignature=1, EnableSecuritySignature=1, EncryptData=1, RestrictNullSessAccess=1)
    + reg(LANMAN + r"Workstation\Parameters", RequireSecuritySignature=1, EnablePlainTextPassword=0, AllowInsecureGuestAuth=0)
    + reg(LSA, LmCompatibilityLevel=5, NoLMHash=1, RestrictAnonymous=1, RestrictAnonymousSAM=1, EveryoneIncludesAnonymous=0)
    + reg(LSA + r"\MSV1_0", NTLMMinClientSec=0x20080000, NTLMMinServerSec=0x20080000, AllowNullSessionFallback=0)
    + reg(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters", SupportedEncryptionTypes=0x7FFFFFF8)
    + reg(r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", UseLogonCredential=0)
    + reg(r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", MinEncryptionLevel=3, SecurityLayer=2, UserAuthentication=1)
    + reg(r"HKLM\SYSTEM\CurrentControlSet\Policies", NtfsEncryptPagingFile=1)
    + reg(r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management", ClearPageFileAtShutdown=1)
    + reg(P + r"\Microsoft\FVE", EncryptionMethodWithXtsOs=7, EncryptionMethodWithXtsFdv=7, EncryptionMethodWithXtsRdv=7))

GROUPS["leaks"] = (
    ("Утечки VPN", "VPN leaks"), ("ничего не уходит мимо туннеля", "nothing gets around the tunnel"),
    [("IPv6 выключен целиком: многие VPN пропускают его мимо себя", "IPv6 is fully off: many VPNs let it pass around them"),
     ("Windows не спрашивает DNS на всех картах сразу и не ищет прокси в сети (WPAD)", "Windows does not ask DNS on every card at once and does not look for a proxy (WPAD)"),
     ("Нет проверки связи с Microsoft при каждом подключении, до включения VPN", "No Microsoft connection check on every connect, before the VPN is on"),
     ("Домашняя сеть становится общедоступной, чужие открытые сети Wi-Fi сами не подключаются", "The home network becomes public, open Wi-Fi networks do not connect by themselves")],
    [("Значок сети может писать «нет доступа к интернету», хотя он есть", "The network icon may say \"no internet\" while it works"),
     ("Сети с входом через страницу (гостиница, метро) сами её не откроют", "Networks with a sign-in page (hotel, metro) will not open it by themselves"),
     ("Обмен файлами в домашней сети закроется, сайты только с IPv6 не откроются", "Home network sharing closes, IPv6-only sites do not open")],
    reg(r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters", DisabledComponents=255)
    + reg(r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters", DisableParallelAandAAAA=1)
    + reg(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp", DisableWpad=1)
    + reg(r"HKLM\SYSTEM\CurrentControlSet\Services\NlaSvc\Parameters\Internet", EnableActiveProbing=0)
    + reg(PW + r"\NetworkConnectivityStatusIndicator", NoActiveProbe=1)
    + reg(PW + r"\WcmSvc\GroupPolicy", fMinimizeConnections=1)
    + reg(r"HKLM\SOFTWARE\Microsoft\PolicyManager\default\WiFi\AllowAutoConnectToWiFiSenseHotspots", value=0)
    + reg(r"HKLM\SOFTWARE\Microsoft\PolicyManager\default\WiFi\AllowWiFiHotSpotReporting", value=0)
    + reg(r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters", DisableIPSourceRouting=2, EnableICMPRedirect=0, Tcp1323Opts=1)
    + [("ps", "SetPublic")])

GROUPS["cloud"] = (
    ("Облако Microsoft", "Microsoft cloud"), ("виджеты, поиск устройства, подсказки и фоновые запросы", "widgets, device search, tips and background requests"),
    [("Виджеты, «Поиск устройства», связь с телефоном, обмен между устройствами, советы в параметрах",
      "Widgets, Find my device, Phone Link, sharing across devices, tips in Settings"),
     ("Загрузка шрифтов, карт, описаний устройств и данных о дисках из интернета", "Online downloads of fonts, maps, device details and disc data"),
     ("Облачные функции Office по содержимому документов, Media Player, Visual Studio, NVIDIA",
      "Office cloud features that read documents, Media Player, Visual Studio, NVIDIA"),
     ("Метрика средств разработки: ещё 20 программ через переменные среды", "Developer tool metrics: 20 more programs via environment variables")],
    [("Украденный ноутбук не найти через Microsoft", "A stolen laptop cannot be found through Microsoft"),
     ("В Office пропадут «Дизайнер», перевод и похожие онлайн-функции", "Office loses Designer, translation and similar online features")],
    reg(P + r"\Microsoft\Dsh", AllowNewsAndInterests=0)
    + reg(P + r"\Microsoft\FindMyDevice", AllowFindMyDevice=0)
    + reg(PW + r"\System", EnableMmx=0, EnableCdp=0, EnableFontProviders=0)
    + reg(PW + r"\Messaging", AllowMessageSync=0)
    + reg(PW + r"\Device Metadata", PreventDeviceMetadataFromNetwork=1)
    + reg(PW + r"\OneDrive", KFMBlockOptIn=1, PreventNetworkTrafficPreUserSignIn=1, EnableFeedbackAndSupport=0)
    + reg(PW + r"\Windows Feeds", EnableFeeds=0)
    + reg(PW + r"\Maps", AutoDownloadAndUpdateMapData=0, AllowUntriggeredNetworkTrafficOnSettingsPage=0)
    + reg(P + r"\Microsoft\PushToInstall", DisablePushToInstall=1)
    + reg(P + r"\Microsoft\Windows NT\CurrentVersion\Software Protection Platform", NoGenTicket=1)
    + reg(P + r"\Microsoft\WindowsMediaPlayer", PreventCDDVDMetadataRetrieval=1, PreventMusicFileMetadataRetrieval=1, PreventRadioPresetsRetrieval=1)
    + reg(P + r"\Microsoft\WMDRM", DisableOnline=1)
    + reg(r"HKCU\Software\Microsoft\MediaPlayer\Preferences", UsageTracking=0, MetadataRetrieval=0)
    + reg(r"HKCU\Software\Policies\Microsoft\Assistance\Client\1.0", NoOnlineAssist=1, NoExplicitFeedback=1, NoImplicitFeedback=1)
    + reg(r"HKCU\Software\Policies\Microsoft\Windows\CloudContent", DisableTailoredExperiencesWithDiagnosticData=1,
          DisableThirdPartySuggestions=1, DisableWindowsSpotlightOnActionCenter=1, DisableWindowsSpotlightOnSettings=1,
          DisableWindowsSpotlightWindowsWelcomeExperience=1, DisableSpotlightCollectionOnDesktop=1)
    + reg(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", AllowOnlineTips=0, NoInternetOpenWith=1, NoWebServices=1,
          NoOnlinePrintsWizard=1, NoPublishingWizard=1)
    + reg(r"HKCU\Software\Policies\Microsoft\office\16.0\common\privacy", UserContentDisabled=2, ControllerConnectedServicesEnabled=2)
    + reg(r"HKCU\Software\Policies\Microsoft\office\16.0\common", QMEnable=0, LinkedIn=0, UpdateReliabilityData=0)
    + reg(r"HKCU\Software\Microsoft\VisualStudio\Telemetry", TurnOffSwitch=1)
    + reg(P + r"\Microsoft\VisualStudio\Feedback", DisableFeedbackDialog=1, DisableEmailInput=1, DisableScreenshotCapture=1)
    + reg(r"HKLM\SOFTWARE\NVIDIA Corporation\Global\FTS", EnableRID44231=0, EnableRID64640=0, EnableRID66610=0)
    + reg(r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment", ASTRO_TELEMETRY_DISABLED="1", NUXT_TELEMETRY_DISABLED="1",
          STORYBOOK_DISABLE_TELEMETRY="1", TURBO_TELEMETRY_DISABLED="1", HF_HUB_DISABLE_TELEMETRY="1", GRADIO_ANALYTICS_ENABLED="False",
          STREAMLIT_BROWSER_GATHER_USAGE_STATS="false", ANONYMIZED_TELEMETRY="False", SCARF_ANALYTICS="false", DISABLE_OPENCOLLECTIVE="1",
          MLFLOW_DISABLE_TELEMETRY="true", EXPO_NO_TELEMETRY="1", YARN_ENABLE_TELEMETRY="0", NG_CLI_ANALYTICS="false", CUBEJS_TELEMETRY="false",
          SF_DISABLE_TELEMETRY="true", HASURA_GRAPHQL_ENABLE_TELEMETRY="false", FUNCTIONS_CORE_TOOLS_TELEMETRY_OPTOUT="1",
          CHECKPOINT_DISABLE="1", POWERSHELL_UPDATECHECK="Off")
    + svc("MapsBroker", "RetailDemo", "wisvc")
    + task("\\Microsoft\\Windows\\Maps\\", "MapsToastTask", "MapsUpdateTask")
    + task("\\Microsoft\\Windows\\Flighting\\FeatureConfig\\", "*")
    + task("\\Microsoft\\Windows\\NetTrace\\", "GatherNetworkInfo"))

GROUPS["traces"] = (
    ("Следы на диске", "Disk traces"), ("Windows не записывает, что ты делал", "Windows stops recording what you did"),
    [("Недавние файлы, частые папки, история запусков и поиска больше не копятся",
      "Recent files, frequent folders, launch and search history stop growing"),
     ("Журнал буфера обмена, кэш миниатюр, Prefetch, дампы памяти, быстрый запуск с копией памяти на диске",
      "Clipboard history, thumbnail cache, Prefetch, memory dumps, fast startup with memory saved on disk")],
    [("Win+V и списки «Недавние» опустеют, при выходе из Windows недавние файлы стираются",
      "Win+V and Recent lists go empty, recent files are erased at sign-out"),
     ("Загрузка Windows и первые запуски программ чуть медленнее, после синего экрана не будет дампа",
      "Windows startup and first app launches get a bit slower, no dump after a blue screen")],
    reg(CU + r"\Policies\Explorer", NoRecentDocsHistory=1, ClearRecentDocsOnExit=1, NoInstrumentation=1, NoRecentDocsNetHood=1)
    + reg(r"HKCU\Software\Policies\Microsoft\Windows\Explorer", DisableSearchHistory=1, DisableThumbsDBOnNetworkFolders=1, HideRecentlyAddedApps=1)
    + reg(CU + r"\Explorer", ShowRecent=0, ShowFrequent=0, ShowCloudFilesInQuickAccess=0)
    + reg(CU + r"\Explorer\Advanced", Start_TrackDocs=0, DisableThumbnailCache=1)
    + reg(CU + r"\Explorer\AutoComplete", AutoSuggest="no")
    + reg(PW + r"\System", AllowClipboardHistory=0)
    + reg(r"HKCU\Software\Microsoft\Clipboard", EnableClipboardHistory=0, EnableCloudClipboard=0, CloudClipboardAutomaticUpload=0)
    + reg(PW + r"\Explorer", DisableGraphRecentItems=1)
    + reg(r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters", EnablePrefetcher=0, EnableSuperfetch=0)
    + reg(r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power", HiberbootEnabled=0)
    + reg(r"HKLM\SYSTEM\CurrentControlSet\Control\CrashControl", CrashDumpEnabled=0)
    + reg(r"HKCU\Software\Microsoft\Windows\Windows Error Reporting", Disabled=1, DontShowUI=1))

GROUPS["device"] = (
    ("Маска устройства", "Device mask"), ("новое имя компьютера и адрес сетевой карты", "new computer name and network card address"),
    [("Имя компьютера станет безликим: DESKTOP- и 7 случайных знаков", "The computer gets a faceless name: DESKTOP- and 7 random characters"),
     ("MAC проводной карты меняется на случайный, роутер и провайдер видят другое устройство",
      "The wired card gets a random MAC, the router and provider see another device")],
    [("Если провайдер привязал интернет к MAC, он пропадёт до возврата: «Вернуть всё» и перезагрузка",
      "If the provider ties the internet to your MAC, it is gone until you restore and restart"),
     ("Сетевые папки и программы с привязкой к имени компьютера его не узнают. Поэтому в «Всё сразу» не входит",
      "Shares and programs tied to the computer name will not recognize it. That is why it is not part of Everything")],
    [("ps", "SetHostName"), ("ps", "SetMac")])
GROUPS["gdid"] = (
    ("Номер Microsoft", "Microsoft device ID"), ("GDID: номер, по которому Microsoft узнаёт компьютер под любым VPN", "GDID: the number Microsoft knows this PC by under any VPN"),
    [("Стирает сохранённый номер устройства и не даёт службе входа Microsoft получить новый", "Erases the saved device number and keeps the Microsoft sign-in service from getting a new one"),
     ("Отключает службу связи устройств (CDP), которая его передаёт", "Turns off the connected devices service (CDP) that shares it")],
    [("Перестанет работать вход Microsoft: Store, Xbox, OneDrive, Outlook, Office, связь с телефоном. Поэтому в «Всё сразу» не входит",
      "Microsoft sign-in stops working: Store, Xbox, OneDrive, Outlook, Office, Phone Link. That is why it is not part of Everything"),
     ("Ключи входа (passkeys) и Windows Hello тоже могут пострадать, на компьютере с аккаунтом Microsoft сначала перейди на локальный вход",
      "Passkeys and Windows Hello may suffer too, on a PC with a Microsoft account switch to a local account first"),
     ("То, что Microsoft уже записала, отсюда не стереть. Полнее номер закрывает открытая программа deGDID",
      "What Microsoft already recorded cannot be erased from here. The open tool deGDID blocks it more completely")],
    svc("CDPSvc") + [("ps", "BlockGdid"), ("ps", "WipeGdid")])
MANUAL = {"device", "gdid"}     # не входят в «Всё сразу»


# ---------- сборка скриптов ----------

def op_line(op):
    kind, *a = op
    if kind == "reg":
        hive, path, name, typ, value = a
        label = path.rsplit("\\", 1)[-1] + "/" + name
        return f"Op {q(label)} {{ PutReg {q(hive)} {q(path)} {q(name)} {q(typ)} {q(value) if typ == 'String' else value} }}"
    if kind == "svc":
        return f"Op {q(a[0])} {{ OffSvc {q(a[0])} }}"
    if kind == "task":
        return f"Op {q(a[1])} {{ OffTask {q(a[0])} {q(a[1])} }}"
    return "Op 'hosts' { PutHosts }" if kind == "hosts" else f"Op {q(a[0])} {{ {a[0]} }}"


def header(sid, run):
    cut = lambda p: p.split("\\", 1)[1]
    return admin.header(sid, run, TRACKERS=TRACKERS, CHROMIUM=[cut(p) for p in CHROMIUM.values()], FIREFOX=cut(FIREFOX))


def build_apply(ids, sid, run):
    out = [header(sid, run)]
    for i in ids:
        ops = GROUPS[i][4]
        out.append(f"$group={q(i)}; $title={q(t(*GROUPS[i][0]))}; $done=0; $total={len(ops)}")
        out += map(op_line, ops)
    return "\n".join(out) + "\nSay 'D' ''\n"


def build_undo(ids, sid, run):
    if set(ids) - set(GROUPS):
        raise ValueError("unknown group")
    return header(sid, run) + f"$ids={admin.ps_list(ids)}\n$bad=UndoWhere {{ $_.group -in $ids }} $true\nSay 'D' ''\n"


# ---------- состояние ----------

def read_value(hive, path, name):
    if not winreg:
        return None
    root = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}[hive]
    try:
        with winreg.OpenKey(root, path) as k:
            return winreg.QueryValueEx(k, name)[0]
    except OSError:
        return None


def is_on(op):
    """Стоит ли настройка. None: без прав администратора не видно."""
    if op[0] == "reg":
        return read_value(*op[1:4]) == op[5]
    if op[0] == "svc":
        return read_value("HKLM", "SYSTEM\\CurrentControlSet\\Services\\" + op[1], "Start") in (None, 4)
    if op[0] == "hosts":
        try:
            return "# security-tool begin" in HOSTS_FILE.read_text("latin-1")
        except OSError:
            return False
    return None


def saved():
    """Сколько старых значений сохранено по разделам."""
    count = {}
    try:
        for line in (admin.DATA / "undo.jsonl").read_text("utf-8").splitlines():
            if line:
                g = json.loads(line).get("group")
                count[g] = count.get(g, 0) + 1
    except (OSError, ValueError):
        pass
    return count


def prepare():
    """Права спросит сама Windows."""
    return True


def run(ids, undo, on):
    tag = uuid.uuid4().hex
    return admin.run_elevated((build_undo if undo else build_apply)(ids, admin.current_sid(), tag), tag, on)
