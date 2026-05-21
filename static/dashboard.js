(() => {
  const storagePrefix = 'hostmate.dashboard.order.';
  const collapsibleStoragePrefix = 'hostmate.dashboard.collapsible.';
  const themeStorageKey = 'hostmate.theme';
  const languageStorageKey = 'hostmate.language';
  const themes = new Set(['blueprint', 'dusk', 'dark']);
  const languages = new Set(['en', 'ru']);
  const translations = {
    en: {
      'brand.subtitle': 'Private AI ops assistant for Debian and Ubuntu VPS hosts',
      'nav.dashboard': 'Dashboard',
      'nav.diagnostics': 'Diagnostics',
      'nav.actions': 'Actions',
      'nav.maintenance': 'Maintenance & Audit',
      'theme.blueprint': 'Blueprint',
      'theme.dusk': 'Dusk',
      'theme.dark': 'Dark',
      'mission.kicker': 'Operator console / VPS maintenance boundary',
      'label.mode': 'Mode:',
      'label.policy': 'policy:',
      'label.currentRun': 'current run:',
      'metric.readiness': 'Readiness',
      'metric.packages': 'Packages',
      'metric.hostState': 'Host state',
      'metric.boundary': 'Boundary',
      'metric.inbox': 'Inbox',
      'metric.executionBoundary': 'Execution boundary',
      'metric.noAdjacentMutation': 'No adjacent mutation by default',
      'status.blocked': 'blocked',
      'status.ready': 'ready',
      'status.review': 'review',
      'status.reboot': 'Reboot',
      'status.stable': 'Stable',
      'status.executeReady': 'execute-ready',
      'status.observeOnly': 'observe-only',
      'unit.blockers': 'blockers',
      'unit.reviews': 'reviews',
      'unit.pending': 'pending',
      'unit.failedUnits': 'failed units',
      'unit.blocked': 'blocked',
      'unit.changed': 'changed',
      'unit.review': 'review',
      'unit.watch': 'watch',
      'unit.updates': 'updates',
      'blueprint.kicker': 'HostMate operator schematic',
      'hud.title': 'Right HUD stack',
      'hud.help': 'Drag cards to reprioritize the operator view. Order is saved locally for this browser.',
      'hud.executionBoundaryCopy': 'Never mutates adjacent services without scoped approval.',
      'hud.reset': 'Reset HUD order',
      'section.maintenanceReadiness': 'Maintenance readiness',
      'section.operatorInbox': 'Operator inbox',
      'section.healthSummary': 'Health summary',
      'section.packageAwareness': 'Package awareness',
      'section.scopedRefresh': 'Scoped metadata refresh',
      'section.updateReview': 'Update review',
      'section.maintenanceDecision': 'Maintenance decision',
      'section.detectedSurfaces': 'Detected host surfaces',
      'collapse.showDetails': 'Show details',
      'collapse.hideDetails': 'Hide details',
      'topology.openReadiness': 'Open readiness',
      'topology.openPackages': 'Open packages',
      'topology.openHost': 'Open host',
      'topology.openSurfaces': 'Open surfaces',
      'topology.openInbox': 'Open inbox',
      'topology.nextInbox': 'Next: operator inbox',
      'topology.openActions': 'Open actions',
      'topology.backHost': 'Back to host state',
      'topology.nextUpdateReview': 'Next: update review',
      'topology.nextDecision': 'Next: maintenance decision',
      'topology.openScopedRefresh': 'Open scoped refresh',
      'topology.openDiagnostics': 'Open diagnostics',
      'common.yes': 'Yes',
      'common.no': 'No',
      'common.mode': 'Mode',
      'common.control': 'Control',
      'common.maintenance': 'Maintenance',
      'common.every': 'every',
      'common.enabled': 'Enabled',
      'common.disabled': 'Disabled',
      'common.configured': 'configured',
      'common.notSet': 'not set',
      'common.factsCollectedAt': 'Facts collected at',
      'common.stateToken': 'State token',
      'common.pendingUpdates': 'Pending updates',
      'common.rebootRequired': 'Reboot required',
      'common.oversizedLogs': 'Oversized logs',
      'common.status': 'Status',
      'common.changedNow': 'Changed now',
      'common.blockingNow': 'Blocking now',
      'common.reviewNext': 'Review next',
      'common.watchlist': 'Watchlist',
      'host.unsupported': 'This platform is observe-only. HostMate blocks execution on unsupported distros.',
      'host.changed': 'Host state changed since HostMate last observed it.',
      'inbox.changedHint': 'Recent drift or state changes that invalidate stale assumptions.',
      'inbox.blockedHint': 'Conditions that currently prevent or narrow execution.',
      'inbox.reviewHint': 'Manual checks that still deserve operator attention.',
      'inbox.watchHint': 'Boundaries to keep explicit while the host evolves.',
      'inbox.noChanged': 'No new drift signals are visible in this snapshot.',
      'inbox.noBlocked': 'No current blockers are visible in this snapshot.',
      'inbox.noReview': 'No follow-up review queue is visible right now.',
      'inbox.noWatch': 'No standing watchlist items are visible in this snapshot.',
      'onboarding.title': 'First-run setup',
      'onboarding.subtitle': 'HostMate starts private by default and only enables proposal mode unless you explicitly allow execution.',
      'onboarding.safeStart': 'For the first run, keep the UI on',
      'onboarding.safeStartRest': 'leave scheduled maintenance disabled, and keep notifications off until the local diagnostics look right.',
      'onboarding.recommendedMode': 'Recommended mode:',
      'onboarding.recommendedControl': 'Recommended control level:',
      'onboarding.recommendedProfile': 'Recommended maintenance profile:',
      'onboarding.bindHost': 'Bind host',
      'onboarding.bindPort': 'Bind port',
      'onboarding.operationMode': 'Operation mode',
      'onboarding.optionObserve': 'Observe',
      'onboarding.optionPropose': 'Propose',
      'onboarding.optionExecute': 'Execute',
      'onboarding.operationHelp': 'Proposal mode lets you review actions before anything runs.',
      'onboarding.controlLevel': 'Control level',
      'onboarding.optionRelaxed': 'Chill / relaxed',
      'onboarding.optionBalanced': 'Balanced',
      'onboarding.optionBalancedLong': 'Positive / balanced',
      'onboarding.optionHardcore': 'Hardcore / explicit',
      'onboarding.controlHelp': 'Balanced keeps scheduled work reviewable while leaving hard safety blockers on.',
      'onboarding.maintenanceProfile': 'Maintenance profile',
      'onboarding.optionPackageMetadataRefresh': 'Package metadata refresh only',
      'onboarding.optionSecurityFirst': 'Security-first',
      'onboarding.optionFullMaintenance': 'Full maintenance',
      'onboarding.maintenanceProfileHelp': 'Metadata refresh is the safest first trial because it stops before installing updates.',
      'onboarding.maintenanceInterval': 'Maintenance interval',
      'onboarding.intervalHelp': 'Longer intervals reduce surprise maintenance during the first pass.',
      'onboarding.journalMaxUse': 'Journal max use',
      'onboarding.journalKeepFree': 'Journal keep free',
      'onboarding.enableOpenAI': 'Enable OpenAI proposals',
      'onboarding.llmHelp': 'Leave this off until you have a key and want HostMate to draft proposals with OpenAI.',
      'onboarding.openAIModel': 'OpenAI model',
      'onboarding.openAIKey': 'OpenAI API key',
      'onboarding.save': 'Save and continue',
      'actions.title': 'Typed actions',
      'actions.subtitle': 'HostMate now exposes a preview-first path: inspect preflight, planned commands, and warnings before approving execution.',
      'actions.noticeStopped': 'Action stopped',
      'actions.noticeUpdate': 'Action update',
      'actions.preflightOk': 'Preflight OK',
      'actions.needsAttention': 'Needs attention',
      'actions.executionBlocked': 'Execution blocked right now:',
      'actions.plannedCommands': 'Planned commands',
      'actions.recordRequest': 'Record request',
      'actions.approveExecute': 'Approve & execute',
      'actions.executionDisabled': 'Execution stays disabled until HostMate runs in execute mode, but preview and request recording still work.',
      'maintenance.statusTitle': 'Maintenance status',
      'maintenance.noticeStopped': 'Maintenance stopped',
      'maintenance.noticeUpdate': 'Maintenance update',
      'maintenance.latestOutcome': 'Latest outcome',
      'maintenance.when': 'When:',
      'maintenance.event': 'Event:',
      'maintenance.action': 'Action:',
      'maintenance.actor': 'Actor:',
      'maintenance.profile': 'Profile:',
      'maintenance.blockedReason': 'Blocked reason',
      'maintenance.latestCheckpoint': 'Latest checkpoint',
      'maintenance.checkpointId': 'ID:',
      'maintenance.created': 'Created:',
      'maintenance.directory': 'Directory:',
      'maintenance.manifest': 'Manifest:',
      'maintenance.checkpointWarnings': 'Checkpoint warnings',
      'maintenance.noCheckpoint': 'No checkpoint bundle has been recorded yet.',
      'maintenance.noOutcome': 'No maintenance outcome has been recorded yet.',
      'maintenance.broadBlocked': 'Broad blocked',
      'maintenance.blockers': 'Blockers',
      'maintenance.reviews': 'Reviews',
      'maintenance.scopedRefresh': 'Scoped refresh',
      'maintenance.doNext': 'Do next:',
      'maintenance.noReadinessItems': 'No readiness blockers or review items are visible in this snapshot.',
      'maintenance.openTypedActions': 'Open typed action previews',
      'dataFlow.title': 'Data flow & egress',
      'dataFlow.activeExternal': 'active external',
      'dataFlow.channels': 'Channels',
      'dataFlow.availableExternal': 'Available external',
      'dataFlow.blocked': 'Blocked',
      'dataFlow.localOnly': 'Local-only',
      'dataFlow.transport': 'Transport:',
      'dataFlow.data': 'Data:',
      'notifications.title': 'External notifications',
      'notifications.subtitle': 'Optional outbound alerts through SMTP email, Telegram Bot API, or an HTTPS webhook. Secrets are never rendered back into this page.',
      'notifications.deliveryStatus': 'Delivery status',
      'notifications.latest': 'Latest:',
      'notifications.source': 'Source:',
      'notifications.noDelivery': 'No notification delivery attempts recorded yet.',
      'notifications.duplicateCooldown': 'Duplicate cooldown:',
      'notifications.eventPolicy': 'Event policy',
      'notifications.testDelivery': 'Test delivery',
      'notifications.message': 'Message',
      'notifications.sendTest': 'Send test notification',
      'notifications.enableEmail': 'Enable email',
      'notifications.smtpHost': 'SMTP host',
      'notifications.smtpPort': 'SMTP port',
      'notifications.smtpSsl': 'SMTP SSL',
      'notifications.emailRequiresTls': 'Email requires STARTTLS or SMTP SSL. Plaintext SMTP is rejected before settings are saved or mail is sent.',
      'notifications.emailUsername': 'Email username',
      'notifications.emailPassword': 'Email password',
      'notifications.from': 'From',
      'notifications.to': 'To',
      'notifications.emailEventTypes': 'Email event routing',
      'notifications.enableTelegram': 'Enable Telegram',
      'notifications.telegramBotToken': 'Telegram bot token',
      'notifications.telegramChatId': 'Telegram chat ID',
      'notifications.telegramEventTypes': 'Telegram event routing',
      'notifications.enableWebhook': 'Enable HTTPS webhook',
      'notifications.webhookUrl': 'Webhook URL',
      'notifications.webhookSecret': 'Webhook bearer secret',
      'notifications.webhookEventTypes': 'Webhook event routing',
      'notifications.webhookPolicy': 'Webhook delivery is outbound-only. HostMate rejects plaintext, localhost, and private IP webhook URLs.',
      'notifications.eventActionExecuted': 'Notify action executed',
      'notifications.eventActionBlocked': 'Notify action blocked',
      'notifications.eventMaintenanceCompleted': 'Notify maintenance completed',
      'notifications.eventMaintenanceBlocked': 'Notify maintenance blocked',
      'notifications.eventPolicy.actionExecute': 'Action executed',
      'notifications.eventPolicy.actionBlocked': 'Action blocked',
      'notifications.eventPolicy.maintenanceRun': 'Maintenance completed',
      'notifications.eventPolicy.maintenanceBlocked': 'Maintenance blocked',
      'notifications.duplicateCooldownSeconds': 'Duplicate cooldown seconds',
      'notifications.save': 'Save notification settings',
      'audit.title': 'Maintenance history & audit',
      'audit.when': 'When',
      'audit.type': 'Type',
      'audit.action': 'Action',
      'audit.summary': 'Summary',
      'audit.none': 'No audit entries yet.',
    },
    ru: {
      'brand.subtitle': 'Приватный AI ops ассистент для Debian и Ubuntu VPS',
      'nav.dashboard': 'Пульт',
      'nav.diagnostics': 'Диагностика',
      'nav.actions': 'Действия',
      'nav.maintenance': 'Обслуживание и аудит',
      'theme.blueprint': 'Схема',
      'theme.dusk': 'Сумерки',
      'theme.dark': 'Тёмная',
      'mission.kicker': 'Операторский пульт / граница обслуживания VPS',
      'label.mode': 'Режим:',
      'label.policy': 'политика:',
      'label.currentRun': 'текущий запуск:',
      'metric.readiness': 'Готовность',
      'metric.packages': 'Пакеты',
      'metric.hostState': 'Состояние хоста',
      'metric.boundary': 'Граница',
      'metric.inbox': 'Инбокс',
      'metric.executionBoundary': 'Граница выполнения',
      'metric.noAdjacentMutation': 'Соседние сервисы не меняются по умолчанию',
      'status.blocked': 'заблокировано',
      'status.ready': 'готово',
      'status.review': 'требует проверки',
      'status.reboot': 'Перезагрузка',
      'status.stable': 'Стабильно',
      'status.executeReady': 'можно выполнять',
      'status.observeOnly': 'только обзор',
      'unit.blockers': 'блокера',
      'unit.reviews': 'проверок',
      'unit.pending': 'ожидают',
      'unit.failedUnits': 'упавших юнитов',
      'unit.blocked': 'заблокировано',
      'unit.changed': 'изменено',
      'unit.review': 'проверка',
      'unit.watch': 'наблюдение',
      'unit.updates': 'обновления',
      'blueprint.kicker': 'Операторская схема HostMate',
      'hud.title': 'Правый HUD-стек',
      'hud.help': 'Перетаскивай карточки, чтобы менять приоритеты операторского вида. Порядок сохраняется в этом браузере.',
      'hud.executionBoundaryCopy': 'Не меняет соседние сервисы без явно заданной области.',
      'hud.reset': 'Сбросить порядок HUD',
      'section.maintenanceReadiness': 'Готовность обслуживания',
      'section.operatorInbox': 'Операторский инбокс',
      'section.healthSummary': 'Сводка здоровья',
      'section.packageAwareness': 'Состояние пакетов',
      'section.scopedRefresh': 'Точечное обновление метаданных',
      'section.updateReview': 'Проверка обновлений',
      'section.maintenanceDecision': 'Решение по обслуживанию',
      'section.detectedSurfaces': 'Найденные поверхности хоста',
      'collapse.showDetails': 'Развернуть',
      'collapse.hideDetails': 'Свернуть',
      'topology.openReadiness': 'Открыть готовность',
      'topology.openPackages': 'Открыть пакеты',
      'topology.openHost': 'Открыть хост',
      'topology.openSurfaces': 'Открыть поверхности',
      'topology.openInbox': 'Открыть инбокс',
      'topology.nextInbox': 'Дальше: инбокс',
      'topology.openActions': 'Открыть действия',
      'topology.backHost': 'Назад к хосту',
      'topology.nextUpdateReview': 'Дальше: проверка обновлений',
      'topology.nextDecision': 'Дальше: решение',
      'topology.openScopedRefresh': 'Открыть точечное обновление',
      'topology.openDiagnostics': 'Открыть диагностику',
      'common.yes': 'Да',
      'common.no': 'Нет',
      'common.mode': 'Режим',
      'common.control': 'Контроль',
      'common.maintenance': 'Обслуживание',
      'common.every': 'каждые',
      'common.enabled': 'Включено',
      'common.disabled': 'Отключено',
      'common.configured': 'настроено',
      'common.notSet': 'не задано',
      'common.factsCollectedAt': 'Факты собраны',
      'common.stateToken': 'Токен состояния',
      'common.pendingUpdates': 'Ожидающие обновления',
      'common.rebootRequired': 'Нужна перезагрузка',
      'common.oversizedLogs': 'Крупные логи',
      'common.status': 'Статус',
      'common.changedNow': 'Изменилось сейчас',
      'common.blockingNow': 'Блокирует сейчас',
      'common.reviewNext': 'Проверить дальше',
      'common.watchlist': 'Наблюдение',
      'host.unsupported': 'Эта платформа работает только в режиме обзора. HostMate блокирует выполнение на неподдерживаемых дистрибутивах.',
      'host.changed': 'Состояние хоста изменилось с момента последнего наблюдения HostMate.',
      'inbox.changedHint': 'Свежие изменения и drift-сигналы, из-за которых старые предположения нельзя считать актуальными.',
      'inbox.blockedHint': 'Условия, которые сейчас запрещают или сужают выполнение.',
      'inbox.reviewHint': 'Ручные проверки, которые ещё требуют внимания оператора.',
      'inbox.watchHint': 'Границы, которые нужно явно держать в голове по мере изменения хоста.',
      'inbox.noChanged': 'Новых drift-сигналов в этом снимке не видно.',
      'inbox.noBlocked': 'Текущих блокеров в этом снимке не видно.',
      'inbox.noReview': 'Очередь ручной проверки сейчас пуста.',
      'inbox.noWatch': 'Постоянных элементов наблюдения в этом снимке не видно.',
      'onboarding.title': 'Первичная настройка',
      'onboarding.subtitle': 'HostMate по умолчанию остается приватным и включает только режим предложений, пока ты явно не разрешишь выполнение.',
      'onboarding.safeStart': 'Для первого запуска оставь UI на',
      'onboarding.safeStartRest': 'оставь плановое обслуживание выключенным и не включай уведомления, пока локальная диагностика не выглядит правильно.',
      'onboarding.recommendedMode': 'Рекомендуемый режим:',
      'onboarding.recommendedControl': 'Рекомендуемый уровень контроля:',
      'onboarding.recommendedProfile': 'Рекомендуемый профиль обслуживания:',
      'onboarding.bindHost': 'Bind host',
      'onboarding.bindPort': 'Bind port',
      'onboarding.operationMode': 'Режим работы',
      'onboarding.optionObserve': 'Наблюдение',
      'onboarding.optionPropose': 'Предлагать',
      'onboarding.optionExecute': 'Выполнять',
      'onboarding.operationHelp': 'Режим предложений дает проверить действия до запуска.',
      'onboarding.controlLevel': 'Уровень контроля',
      'onboarding.optionRelaxed': 'Спокойный / relaxed',
      'onboarding.optionBalanced': 'Сбалансированный',
      'onboarding.optionBalancedLong': 'Позитивный / balanced',
      'onboarding.optionHardcore': 'Жесткий / explicit',
      'onboarding.controlHelp': 'Balanced оставляет плановые действия проверяемыми и не отключает жесткие блокеры безопасности.',
      'onboarding.maintenanceProfile': 'Профиль обслуживания',
      'onboarding.optionPackageMetadataRefresh': 'Только обновление метаданных пакетов',
      'onboarding.optionSecurityFirst': 'Сначала безопасность',
      'onboarding.optionFullMaintenance': 'Полное обслуживание',
      'onboarding.maintenanceProfileHelp': 'Обновление метаданных - самый безопасный первый тест, потому что он останавливается до установки обновлений.',
      'onboarding.maintenanceInterval': 'Интервал обслуживания',
      'onboarding.intervalHelp': 'Длинные интервалы уменьшают шанс неожиданного обслуживания при первом проходе.',
      'onboarding.journalMaxUse': 'Максимум journal',
      'onboarding.journalKeepFree': 'Свободно для journal',
      'onboarding.enableOpenAI': 'Включить OpenAI предложения',
      'onboarding.llmHelp': 'Оставь выключенным, пока нет ключа и пока не нужно, чтобы HostMate черновал предложения через OpenAI.',
      'onboarding.openAIModel': 'Модель OpenAI',
      'onboarding.openAIKey': 'OpenAI API key',
      'onboarding.save': 'Сохранить и продолжить',
      'actions.title': 'Типизированные действия',
      'actions.subtitle': 'HostMate работает через preview-first путь: сначала предосмотр preflight, команд и предупреждений, потом явное подтверждение выполнения.',
      'actions.noticeStopped': 'Действие остановлено',
      'actions.noticeUpdate': 'Обновление действия',
      'actions.preflightOk': 'Preflight OK',
      'actions.needsAttention': 'Нужно внимание',
      'actions.executionBlocked': 'Выполнение сейчас заблокировано:',
      'actions.plannedCommands': 'Планируемые команды',
      'actions.recordRequest': 'Записать запрос',
      'actions.approveExecute': 'Подтвердить и выполнить',
      'actions.executionDisabled': 'Выполнение отключено, пока HostMate не запущен в режиме execute, но предосмотр и запись запросов работают.',
      'maintenance.statusTitle': 'Статус обслуживания',
      'maintenance.noticeStopped': 'Обслуживание остановлено',
      'maintenance.noticeUpdate': 'Обновление обслуживания',
      'maintenance.latestOutcome': 'Последний результат',
      'maintenance.when': 'Когда:',
      'maintenance.event': 'Событие:',
      'maintenance.action': 'Действие:',
      'maintenance.actor': 'Актор:',
      'maintenance.profile': 'Профиль:',
      'maintenance.blockedReason': 'Причина блокировки',
      'maintenance.latestCheckpoint': 'Последний checkpoint',
      'maintenance.checkpointId': 'ID:',
      'maintenance.created': 'Создан:',
      'maintenance.directory': 'Каталог:',
      'maintenance.manifest': 'Манифест:',
      'maintenance.checkpointWarnings': 'Предупреждения checkpoint',
      'maintenance.noCheckpoint': 'Checkpoint bundle пока не записан.',
      'maintenance.noOutcome': 'Результаты обслуживания пока не записаны.',
      'maintenance.broadBlocked': 'Широкое обслуживание заблокировано',
      'maintenance.blockers': 'Блокеры',
      'maintenance.reviews': 'Проверки',
      'maintenance.scopedRefresh': 'Точечное обновление',
      'maintenance.doNext': 'Что дальше:',
      'maintenance.noReadinessItems': 'В этом снимке нет видимых блокеров или пунктов проверки.',
      'maintenance.openTypedActions': 'Открыть предосмотр действий',
      'dataFlow.title': 'Потоки данных и egress',
      'dataFlow.activeExternal': 'активных внешних',
      'dataFlow.channels': 'Каналы',
      'dataFlow.availableExternal': 'Доступно внешних',
      'dataFlow.blocked': 'Заблокировано',
      'dataFlow.localOnly': 'Только локально',
      'dataFlow.transport': 'Транспорт:',
      'dataFlow.data': 'Данные:',
      'notifications.title': 'Внешние уведомления',
      'notifications.subtitle': 'Опциональные исходящие уведомления через SMTP email, Telegram Bot API или HTTPS webhook. Секреты никогда не выводятся обратно на эту страницу.',
      'notifications.deliveryStatus': 'Статус доставки',
      'notifications.latest': 'Последнее:',
      'notifications.source': 'Источник:',
      'notifications.noDelivery': 'Попыток доставки уведомлений пока нет.',
      'notifications.duplicateCooldown': 'Cooldown дублей:',
      'notifications.eventPolicy': 'Политика событий',
      'notifications.testDelivery': 'Тестовая доставка',
      'notifications.message': 'Сообщение',
      'notifications.sendTest': 'Отправить тестовое уведомление',
      'notifications.enableEmail': 'Включить email',
      'notifications.smtpHost': 'SMTP host',
      'notifications.smtpPort': 'SMTP port',
      'notifications.smtpSsl': 'SMTP SSL',
      'notifications.emailRequiresTls': 'Email требует STARTTLS или SMTP SSL. Plaintext SMTP отклоняется до сохранения настроек или отправки письма.',
      'notifications.emailUsername': 'Email username',
      'notifications.emailPassword': 'Email password',
      'notifications.from': 'From',
      'notifications.to': 'To',
      'notifications.emailEventTypes': 'Маршрутизация событий email',
      'notifications.enableTelegram': 'Включить Telegram',
      'notifications.telegramBotToken': 'Telegram bot token',
      'notifications.telegramChatId': 'Telegram chat ID',
      'notifications.telegramEventTypes': 'Маршрутизация событий Telegram',
      'notifications.enableWebhook': 'Включить HTTPS webhook',
      'notifications.webhookUrl': 'Webhook URL',
      'notifications.webhookSecret': 'Webhook bearer secret',
      'notifications.webhookEventTypes': 'Маршрутизация событий webhook',
      'notifications.webhookPolicy': 'Webhook работает только на исходящую доставку. HostMate отклоняет plaintext, localhost и private IP webhook URL.',
      'notifications.eventActionExecuted': 'Уведомлять о выполненном действии',
      'notifications.eventActionBlocked': 'Уведомлять о заблокированном действии',
      'notifications.eventMaintenanceCompleted': 'Уведомлять о завершенном обслуживании',
      'notifications.eventMaintenanceBlocked': 'Уведомлять о заблокированном обслуживании',
      'notifications.eventPolicy.actionExecute': 'Действие выполнено',
      'notifications.eventPolicy.actionBlocked': 'Действие заблокировано',
      'notifications.eventPolicy.maintenanceRun': 'Обслуживание завершено',
      'notifications.eventPolicy.maintenanceBlocked': 'Обслуживание заблокировано',
      'notifications.duplicateCooldownSeconds': 'Duplicate cooldown, секунды',
      'notifications.save': 'Сохранить настройки уведомлений',
      'audit.title': 'История обслуживания и аудит',
      'audit.when': 'Когда',
      'audit.type': 'Тип',
      'audit.action': 'Действие',
      'audit.summary': 'Сводка',
      'audit.none': 'Записей аудита пока нет.',
    },
  };

  function storageGet(key) {
    try {
      return localStorage.getItem(key);
    } catch {
      return null;
    }
  }

  function storageSet(key, value) {
    try {
      localStorage.setItem(key, value);
      return true;
    } catch {
      return false;
    }
  }

  function storageRemove(key) {
    try {
      localStorage.removeItem(key);
    } catch {
      // Visual-only persistence is optional.
    }
  }

  function getAfterElement(container, y) {
    const candidates = [...container.querySelectorAll('[data-dnd-card]:not(.is-dragging)')];
    return candidates.reduce(
      (closest, child) => {
        const box = child.getBoundingClientRect();
        const offset = y - box.top - box.height / 2;
        if (offset < 0 && offset > closest.offset) {
          return { offset, element: child };
        }
        return closest;
      },
      { offset: Number.NEGATIVE_INFINITY, element: null },
    ).element;
  }

  function saveOrder(container) {
    const group = container.dataset.dndGroup;
    const order = [...container.querySelectorAll('[data-dnd-card]')].map((card) => card.dataset.dndCard);
    if (storageSet(`${storagePrefix}${group}`, JSON.stringify(order))) {
      container.classList.add('dnd-saved');
      window.setTimeout(() => container.classList.remove('dnd-saved'), 650);
    }
  }

  function restoreOrder(container) {
    const group = container.dataset.dndGroup;
    const raw = storageGet(`${storagePrefix}${group}`);
    if (!raw) return;

    let order;
    try {
      order = JSON.parse(raw);
    } catch {
      storageRemove(`${storagePrefix}${group}`);
      return;
    }

    const cards = new Map([...container.querySelectorAll('[data-dnd-card]')].map((card) => [card.dataset.dndCard, card]));
    for (const id of order) {
      const card = cards.get(id);
      if (card) container.insertBefore(card, container.querySelector('[data-reset-layout]'));
    }
  }

  function attachHoverTelemetry(root) {
    const hoverTargets = root.querySelectorAll(
      '.mission-panel, .mission-metric, .hud-stack-header, .hud-card, .surface-card, .action-card, .stat, .card, button, .shell-nav a',
    );
    for (const target of hoverTargets) {
      const shouldDrawEnergyBorder = !target.closest('.theme-switcher') && !target.closest('.language-switcher');
      const hasEnergyBorder = [...target.children].some((child) => child.classList.contains('energy-border'));
      if (shouldDrawEnergyBorder && !hasEnergyBorder) {
        const energyBorder = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
        energyBorder.setAttribute('class', 'energy-border');
        energyBorder.setAttribute('aria-hidden', 'true');
        energyBorder.setAttribute('focusable', 'false');
        if (target.matches('.shell-nav a')) {
          energyBorder.classList.add('energy-border--menu');
        }

        for (const className of ['energy-border-track', 'energy-border-pulse']) {
          const rect = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
          rect.classList.add(className);
          rect.setAttribute('pathLength', '100');
          energyBorder.append(rect);
        }

        target.append(energyBorder);
        syncEnergyBorder(target, energyBorder);
        if ('ResizeObserver' in window) {
          const observer = new ResizeObserver(() => syncEnergyBorder(target, energyBorder));
          observer.observe(target);
        }
      }
      if (shouldDrawEnergyBorder) {
        target.classList.add('has-energy-border');
      }
      target.addEventListener('pointerenter', () => target.classList.add('is-hovered'));
      target.addEventListener('pointerleave', () => target.classList.remove('is-hovered'));
      target.addEventListener('focusin', () => target.classList.add('is-hovered'));
      target.addEventListener('focusout', () => target.classList.remove('is-hovered'));
    }
  }

  function syncEnergyBorder(target, svg) {
    const box = target.getBoundingClientRect();
    const style = window.getComputedStyle(target);
    const width = Math.max(1, Math.round(box.width));
    const height = Math.max(1, Math.round(box.height));
    const strokeWidth = 1.6;
    const rawRadius = Math.max(0, Number.parseFloat(style.borderRadius) || 0);
    const borderWidth = Math.max(0, Number.parseFloat(style.borderTopWidth) || 0);
    const isMenuItem = target.matches('.shell-nav a');
    const offset = isMenuItem ? Math.max(0.5, borderWidth / 2) : strokeWidth / 2;
    const radius = Math.min(rawRadius, Math.max(0, width / 2 - offset), Math.max(0, height / 2 - offset));

    svg.setAttribute('viewBox', `0 0 ${width} ${height}`);
    svg.setAttribute('preserveAspectRatio', 'none');

    for (const rect of svg.querySelectorAll('rect')) {
      rect.setAttribute('x', String(offset));
      rect.setAttribute('y', String(offset));
      rect.setAttribute('width', String(Math.max(1, width - offset * 2)));
      rect.setAttribute('height', String(Math.max(1, height - offset * 2)));
      rect.setAttribute('rx', String(radius));
      rect.setAttribute('ry', String(radius));
    }
  }

  function attachDragAndDrop(container) {
    restoreOrder(container);

    const cards = container.querySelectorAll('[data-dnd-card]');
    for (const card of cards) {
      card.setAttribute('aria-grabbed', 'false');
      card.title = 'Drag to reorder this visual HUD panel.';

      card.addEventListener('dragstart', (event) => {
        event.dataTransfer.effectAllowed = 'move';
        event.dataTransfer.setData('text/plain', card.dataset.dndCard);
        card.classList.add('is-dragging');
        card.setAttribute('aria-grabbed', 'true');
        container.classList.add('dnd-active');
      });

      card.addEventListener('dragend', () => {
        card.classList.remove('is-dragging');
        card.setAttribute('aria-grabbed', 'false');
        container.classList.remove('dnd-active');
        for (const item of cards) item.classList.remove('dnd-drop-target');
        saveOrder(container);
      });

      card.addEventListener('keydown', (event) => {
        if (event.key !== 'ArrowUp' && event.key !== 'ArrowDown') return;
        event.preventDefault();
        if (event.key === 'ArrowUp' && card.previousElementSibling?.matches('[data-dnd-card]')) {
          container.insertBefore(card, card.previousElementSibling);
          saveOrder(container);
        }
        if (event.key === 'ArrowDown' && card.nextElementSibling?.matches('[data-dnd-card]')) {
          container.insertBefore(card.nextElementSibling, card);
          saveOrder(container);
        }
        card.focus();
      });
    }

    container.addEventListener('dragover', (event) => {
      event.preventDefault();
      const dragging = container.querySelector('.is-dragging');
      if (!dragging) return;

      const afterElement = getAfterElement(container, event.clientY);
      for (const card of cards) card.classList.remove('dnd-drop-target');
      if (afterElement) {
        afterElement.classList.add('dnd-drop-target');
        container.insertBefore(dragging, afterElement);
      } else {
        container.insertBefore(dragging, container.querySelector('[data-reset-layout]'));
      }
    });
  }

  function attachResetButtons(root) {
    for (const button of root.querySelectorAll('[data-reset-layout]')) {
      button.addEventListener('click', () => {
        storageRemove(`${storagePrefix}${button.dataset.resetLayout}`);
        window.location.reload();
      });
    }
  }

  function attachTopologyLinks(root) {
    for (const link of root.querySelectorAll('.topology-link[href^="#"]')) {
      link.addEventListener('click', (event) => {
        const target = document.querySelector(link.getAttribute('href'));
        if (!target) return;

        event.preventDefault();
        try {
          window.history.pushState(null, '', link.getAttribute('href'));
        } catch {
          // Hash navigation is convenience-only.
        }
        revealDashboardTarget(target, { behavior: 'smooth', persist: true });
      });
    }
  }

  function currentDictionary() {
    return translations[document.documentElement.dataset.language] || translations.en;
  }

  function syncCollapsibleToggle(details) {
    const toggle = details.querySelector(':scope > summary .collapsible-toggle');
    if (!toggle) return;
    const key = details.open ? 'collapse.hideDetails' : 'collapse.showDetails';
    toggle.textContent = currentDictionary()[key] || translations.en[key];
  }

  function syncCollapsibleToggles(root) {
    for (const details of root.querySelectorAll('.collapsible-card')) {
      syncCollapsibleToggle(details);
    }
  }

  function collapsibleStorageKey(details) {
    if (!details.id) return null;
    return `${collapsibleStoragePrefix}${details.id}`;
  }

  function restoreCollapsibleState(details) {
    const key = collapsibleStorageKey(details);
    if (!key) return;
    const saved = storageGet(key);
    if (saved === 'open') {
      details.open = true;
    } else if (saved === 'closed') {
      details.open = false;
    }
  }

  function saveCollapsibleState(details) {
    const key = collapsibleStorageKey(details);
    if (!key) return;
    storageSet(key, details.open ? 'open' : 'closed');
  }

  function attachCollapsibleSections(root) {
    for (const details of root.querySelectorAll('.collapsible-card')) {
      restoreCollapsibleState(details);
      syncCollapsibleToggle(details);
      details.addEventListener('toggle', () => {
        syncCollapsibleToggle(details);
        saveCollapsibleState(details);
      });
    }
  }

  function revealDashboardTarget(target, options = {}) {
    const details = target instanceof HTMLDetailsElement ? target : target.closest('details');
    if (details instanceof HTMLDetailsElement) {
      details.open = true;
      syncCollapsibleToggle(details);
      if (options.persist) saveCollapsibleState(details);
    }
    target.scrollIntoView({ behavior: options.behavior || 'auto', block: 'start' });
    target.classList.add('topology-highlight');
    target.setAttribute('tabindex', '-1');
    target.focus({ preventScroll: true });
    window.setTimeout(() => target.classList.remove('topology-highlight'), 1100);
  }

  function revealHashTarget(options = {}) {
    const hash = window.location.hash;
    if (!hash || hash.length < 2) return;
    let id;
    try {
      id = decodeURIComponent(hash.slice(1));
    } catch {
      id = hash.slice(1);
    }
    const target = document.getElementById(id);
    if (!target) return;
    revealDashboardTarget(target, options);
  }

  function applyTheme(theme) {
    const nextTheme = themes.has(theme) ? theme : 'blueprint';
    document.documentElement.dataset.theme = nextTheme;
    for (const button of document.querySelectorAll('[data-theme-choice]')) {
      const active = button.dataset.themeChoice === nextTheme;
      button.classList.toggle('is-active', active);
      button.setAttribute('aria-pressed', String(active));
    }
  }

  function attachThemeSwitcher() {
    const urlTheme = new URLSearchParams(window.location.search).get('theme');
    if (themes.has(urlTheme)) {
      storageSet(themeStorageKey, urlTheme);
    }
    applyTheme(storageGet(themeStorageKey) || 'blueprint');
    for (const button of document.querySelectorAll('[data-theme-choice]')) {
      button.addEventListener('click', () => {
        const theme = button.dataset.themeChoice;
        if (!themes.has(theme)) return;
        storageSet(themeStorageKey, theme);
        applyTheme(theme);
      });
    }
  }

  function applyLanguage(language) {
    const nextLanguage = languages.has(language) ? language : 'en';
    const dictionary = translations[nextLanguage] || translations.en;
    document.documentElement.lang = nextLanguage;
    document.documentElement.dataset.language = nextLanguage;

    for (const element of document.querySelectorAll('[data-i18n]')) {
      const key = element.dataset.i18n;
      if (key && dictionary[key]) {
        element.textContent = dictionary[key];
      }
    }

    for (const element of document.querySelectorAll('[data-i18n-placeholder]')) {
      const key = element.dataset.i18nPlaceholder;
      if (key && dictionary[key]) {
        element.setAttribute('placeholder', dictionary[key]);
      }
    }

    for (const button of document.querySelectorAll('[data-language-choice]')) {
      const active = button.dataset.languageChoice === nextLanguage;
      button.classList.toggle('is-active', active);
      button.setAttribute('aria-pressed', String(active));
    }
    syncCollapsibleToggles(document);
  }

  function attachLanguageSwitcher() {
    const urlLanguage = new URLSearchParams(window.location.search).get('lang');
    if (languages.has(urlLanguage)) {
      storageSet(languageStorageKey, urlLanguage);
    }
    applyLanguage(storageGet(languageStorageKey) || 'en');
    for (const button of document.querySelectorAll('[data-language-choice]')) {
      button.addEventListener('click', () => {
        const language = button.dataset.languageChoice;
        if (!languages.has(language)) return;
        storageSet(languageStorageKey, language);
        applyLanguage(language);
      });
    }
  }

  attachThemeSwitcher();
  attachLanguageSwitcher();
  attachHoverTelemetry(document);

  const dashboard = document.querySelector('[data-dashboard-interactive]');
  if (!dashboard) return;

  attachResetButtons(dashboard);
  attachTopologyLinks(dashboard);
  attachCollapsibleSections(dashboard);
  revealHashTarget({ behavior: 'auto', persist: false });
  window.addEventListener('hashchange', () => revealHashTarget({ behavior: 'smooth', persist: false }));
  for (const container of dashboard.querySelectorAll('[data-dnd-group]')) {
    attachDragAndDrop(container);
  }
})();
