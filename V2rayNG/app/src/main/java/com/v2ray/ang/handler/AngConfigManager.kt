package com.v2ray.ang.handler

import android.content.Context
import android.graphics.Bitmap
import android.text.TextUtils
import com.v2ray.ang.AppConfig
import com.v2ray.ang.core.CoreConfigManager
import com.v2ray.ang.dto.SubscriptionUpdateResult
import com.v2ray.ang.dto.UrlContentRequest
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.dto.entities.SubscriptionCache
import com.v2ray.ang.dto.entities.SubscriptionItem
import com.v2ray.ang.dto.entities.SubscriptionUsageInfo
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.extension.isNotNullEmpty
import com.v2ray.ang.fmt.CustomFmt
import com.v2ray.ang.fmt.AmneziaFmt
import com.v2ray.ang.fmt.CustomOutboundFmt
import com.v2ray.ang.fmt.FptnFmt
import com.v2ray.ang.fmt.Hysteria2Fmt
import com.v2ray.ang.fmt.HysteriaFmt
import com.v2ray.ang.fmt.MasqueFmt
import com.v2ray.ang.fmt.MimicFmt
import com.v2ray.ang.fmt.NaiveFmt
import com.v2ray.ang.fmt.OpenconnectFmt
import com.v2ray.ang.fmt.ShadowsocksFmt
import com.v2ray.ang.fmt.SocksFmt
import com.v2ray.ang.fmt.TrojanFmt
import com.v2ray.ang.fmt.V2rayNFmt
import com.v2ray.ang.fmt.VlessFmt
import com.v2ray.ang.fmt.VmessFmt
import com.v2ray.ang.fmt.WireguardFmt
import com.v2ray.ang.AngApplication
import com.v2ray.ang.R
import com.v2ray.ang.extension.toast
import com.v2ray.ang.util.ActiveProfileRoute
import com.v2ray.ang.util.HttpUtil
import com.v2ray.ang.util.JsonUtil
import com.v2ray.ang.util.LogUtil
import com.v2ray.ang.util.QRCodeDecoder
import com.v2ray.ang.util.SubscriptionContentConverter
import com.v2ray.ang.util.TlsCertFetcher
import com.v2ray.ang.util.NoiseProfileUtil
import com.v2ray.ang.util.Utils
import okhttp3.Headers
import java.io.IOException
import java.net.URI
import javax.net.ssl.SSLException

object AngConfigManager {

    /** How many times a subscription body is fetched before giving up. */
    /**
     * Попыток скачивания тела подписки. 10 вместо 6: обрыв TLS у провайдера
     * длится минутами, а каждая попытка дешёвая (backoff до 30 с).
     */
    private const val SUBSCRIPTION_FETCH_ATTEMPTS = 10

    private data class ParsedProfile(
        val profile: ProfileItem,
        val rawConfig: String? = null,
    )

    // Parser mapping for different config types (lazy initialized)
    private val configFmtParsers: Map<String, (String) -> ProfileItem?> by lazy {
        mapOf(
            EConfigType.VMESS.protocolScheme to VmessFmt::parse,
            EConfigType.SHADOWSOCKS.protocolScheme to ShadowsocksFmt::parse,
            EConfigType.SOCKS.protocolScheme to SocksFmt::parse,
            AppConfig.SOCKS4 to SocksFmt::parse,
            AppConfig.SOCKS5 to SocksFmt::parse,
            // HTTP-профиль: ссылка http://user:pass@host:port. Guard по userinfo:
            // URL подписки (loopback/private) userinfo не несут и продолжают
            // обрабатываться как подписки, а экспорт HTTP-профиля всегда
            // содержит userinfo — round-trip замыкается.
            AppConfig.HTTP to AngConfigManager::parseHttpProfile,
            EConfigType.TROJAN.protocolScheme to TrojanFmt::parse,
            EConfigType.VLESS.protocolScheme to VlessFmt::parse,
            EConfigType.WIREGUARD.protocolScheme to WireguardFmt::parse,
            EConfigType.HYSTERIA2.protocolScheme to Hysteria2Fmt::parse,
            EConfigType.HYSTERIA.protocolScheme to HysteriaFmt::parse,
            EConfigType.MASQUE.protocolScheme to MasqueFmt::parse,
            AppConfig.HY2 to Hysteria2Fmt::parse,
            AppConfig.AMNEZIAWG to AmneziaFmt::parse,
            AppConfig.NAIVE to NaiveFmt::parse,
            AppConfig.OPENCONNECT to OpenconnectFmt::parse,
            AppConfig.ANYCONNECT to OpenconnectFmt::parse,
            AppConfig.FPTN to FptnFmt::parse,
            AppConfig.MIMIC to MimicFmt::parse,
        )
    }

    /**
     * Парсер http:// ссылок как HTTP-профиль: только при наличии userinfo
     * (иначе это URL подписки/ресурса, а не профиль). Поля берутся из
     * SocksFmt (та же схема user:pass@host:port), тип принудительно HTTP.
     */
    internal fun parseHttpProfile(str: String): ProfileItem? {
        val uri = runCatching { java.net.URI(com.v2ray.ang.util.Utils.fixIllegalUrl(str)) }.getOrNull()
            ?: return null
        if (uri.userInfo.isNullOrEmpty()) return null
        val base = SocksFmt.parse(str) ?: return null
        return base.copy(configType = EConfigType.HTTP)
    }

    /**
     * Shares the configuration to the clipboard.
     *
     * @param context The context.
     * @param guid The GUID of the configuration.
     * @return The result code.
     */
    fun share2Clipboard(context: Context, guid: String): Int {
        try {
            val conf = shareConfig(guid)
            if (TextUtils.isEmpty(conf)) {
                return -1
            }

            Utils.setClipboard(context, conf)

        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "Failed to share config to clipboard", e)
            return -1
        }
        return 0
    }

    /**
     * Shares non-custom configurations to the clipboard.
     *
     * @param context The context.
     * @param serverList The list of server GUIDs.
     * @return The number of configurations shared.
     */
    fun shareNonCustomConfigsToClipboard(context: Context, serverList: List<String>): Int {
        try {
            val sb = StringBuilder()
            for (guid in serverList) {
                val url = shareConfig(guid)
                if (TextUtils.isEmpty(url)) {
                    continue
                }
                sb.append(url)
                sb.appendLine()
            }
            if (sb.count() > 0) {
                Utils.setClipboard(context, sb.toString())
            }
            return sb.lines().count() - 1
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "Failed to share non-custom configs to clipboard", e)
            return -1
        }
    }

    /**
     * Shares the configuration as a QR code.
     *
     * @param guid The GUID of the configuration.
     * @return The QR code bitmap.
     */
    /**
     * Публичная ссылка профиля (для сообщений об ошибках экспорта):
     * переиспользует приватный shareConfig без побочных эффектов.
     */
    fun shareLink(guid: String): String = shareConfig(guid)

    fun share2QRCode(guid: String): List<Bitmap> {
        try {
            val conf = shareConfig(guid)
            if (TextUtils.isEmpty(conf)) {
                return emptyList()
            }
            // Сегментированный экспорт: длинная ссылка (шум, маски) режется на
            // целые куски, каждый — отдельный QR; ничего не урезается.
            return QRCodeDecoder.createQRCodeList(conf)

        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "Failed to share config as QR code", e)
            return emptyList()
        }
    }

    /**
     * Shares the full content of the configuration to the clipboard.
     *
     * @param context The context.
     * @param guid The GUID of the configuration.
     * @return The result code.
     */
    fun shareFullContent2Clipboard(context: Context, guid: String?): Int {
        try {
            if (guid == null) return -1
            val result = CoreConfigManager.getV2rayConfig(context, guid)
            if (result.status) {
                Utils.setClipboard(context, result.content)
            } else {
                return -1
            }
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "Failed to share full content to clipboard", e)
            return -1
        }
        return 0
    }

    /**
     * Shares the configuration.
     *
     * @param guid The GUID of the configuration.
     * @return The configuration string.
     */
    private fun shareConfig(guid: String): String {
        try {
            val config = MmkvManager.decodeServerConfig(guid) ?: return ""

            // Custom profiles export as their raw JSON so a later import
            // restores them losslessly; internal groups have nothing to share.
            if (config.configType == EConfigType.CUSTOM ||
                config.configType == EConfigType.CUSTOM_OUTBOUND
            ) {
                return MmkvManager.decodeServerRaw(guid).orEmpty()
            }

            // NOTE on the contract below: every `toUri` must return the *body*
            // only, because this function prepends `protocolScheme` itself. The
            // fork-only formats originally returned a full link including their
            // own scheme, which produced a doubled prefix such as
            // `fptn://fptn://user:pass@host:port`. Those formats are normalised
            // to return the body only.
            val uriBody = when (config.configType) {
                EConfigType.VMESS -> VmessFmt.toUri(config)
                EConfigType.SHADOWSOCKS -> ShadowsocksFmt.toUri(config)
                EConfigType.SOCKS -> SocksFmt.toUri(config)
                EConfigType.HTTP -> SocksFmt.toUri(config)
                EConfigType.VLESS -> VlessFmt.toUri(config)
                EConfigType.TROJAN -> TrojanFmt.toUri(config)
                EConfigType.WIREGUARD -> WireguardFmt.toUri(config)
                EConfigType.HYSTERIA2 -> Hysteria2Fmt.toUri(config)
                EConfigType.HYSTERIA -> HysteriaFmt.toUri(config)
                EConfigType.MASQUE -> MasqueFmt.toUri(config)
                // Fork-only protocols. Without these branches every profile of
                // these types hit `else -> return ""`, so share-to-clipboard
                // returned -1, share-to-QR returned null and bulk export
                // silently skipped them - even though each format implements
                // toUri and the parser map already imports them.
                EConfigType.AMNEZIAWG -> AmneziaFmt.toUri(config)
                EConfigType.NAIVE -> NaiveFmt.toUri(config)
                EConfigType.OPENCONNECT -> OpenconnectFmt.toUri(config)
                EConfigType.FPTN -> FptnFmt.toUri(config)
                EConfigType.MIMIC -> MimicFmt.toUri(config)
                else -> return ""
            }
            return config.configType.protocolScheme + uriBody
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "Failed to share config for GUID: $guid", e)
            return ""
        }
    }

    /**
     * Imports a batch of configurations.
     *
     * @param server The server string.
     * @param subid The subscription ID.
     * @param append Whether to append the configurations.
     * @return A pair containing the number of configurations and subscriptions imported.
     */
    fun importBatchConfig(server: String?, subid: String, append: Boolean): Pair<Int, Int> {
        return try {
            var count = parseBatchConfig(Utils.decode(server), subid, append)
            if (count <= 0) {
                count = parseBatchConfig(server, subid, append)
            }
            if (count <= 0) {
                count = parseCustomConfigServer(server, subid, append)
            }

            var countSub = parseBatchSubscription(server)
            if (countSub <= 0) {
                countSub = parseBatchSubscription(Utils.decode(server))
            }
            if (countSub > 0) {
                updateConfigViaSubAll()
            }

            count to countSub
        } catch (e: ProfileStorageException) {
            LogUtil.e(AppConfig.TAG, "Failed to store imported profiles", e)
            0 to 0
        }
    }

    /**
     * Parses a batch of subscriptions.
     *
     * @param servers The servers string.
     * @return The number of subscriptions parsed.
     */
    private fun parseBatchSubscription(servers: String?): Int {
        try {
            if (servers == null) {
                return 0
            }

            var count = 0
            servers.lines()
                .distinct()
                .forEach { str ->
                    if (Utils.isValidSubUrl(str)) {
                        count += importUrlAsSubscription(str)
                    }
                }
            return count
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "Failed to parse batch subscription", e)
        }
        return 0
    }

    /**
     * Parses a batch of configurations.
     *
     * @param servers The servers string.
     * @param subid The subscription ID.
     * @param append Whether to append the configurations.
     * @return The number of configurations parsed.
     */
    private fun parseBatchConfig(servers: String?, subid: String, append: Boolean): Int {
        try {
            if (servers == null) {
                return 0
            }
            val subItem = MmkvManager.decodeSubscription(subid)

            // Parse all configs first (no I/O during parsing)
            val configs = mutableListOf<ParsedProfile>()
            val v2raynLines = mutableListOf<String>()

            servers.lines()
                .distinct()
                .reversed()
                .forEach {
                    if (it.startsWith(AppConfig.V2RAYNFMTS, ignoreCase = true)) {
                        v2raynLines.add(it)
                    } else {
                        val config = parseConfig(it, subid, subItem)
                        if (config != null) {
                            configs.add(ParsedProfile(profile = config))
                            return@forEach
                        }

                        // Lines starting with '{' may be compact custom JSON configs
                        // (e.g. balancer/multi-server configs kept by SubscriptionContentConverter).
                        // Try them as custom configs so they aren't silently dropped.
                        val trimmed = it.trim()
                        if (trimmed.startsWith("{")) {
                            try {
                                val custom = CustomFmt.parse(trimmed)
                                custom.subscriptionId = subid
                                custom.description = generateDescription(custom)
                                configs.add(
                                    ParsedProfile(profile = custom, rawConfig = trimmed)
                                )
                            } catch (_: Exception) {
                                // Not a valid custom config — skip
                            }
                        }
                    }
                }

            val v2raynConfigs = V2rayNFmt.parse(v2raynLines, subid).map(::ParsedProfile)
            val allConfigs = v2raynConfigs + configs

            if (allConfigs.isNotEmpty()) {
                // Выверенный порядок: сначала добираем недостающие отпечатки,
                // затем применяем авто-allowInsecure, и только потом сохраняем.
                //
                // Охват — ВСЕ профили подписки, включая разобранные V2rayNFmt:
                // требование владельца «в каждом профиле с каждым протоколом».
                // Раньше авто-allowInsecure жил внутри parseConfig и до v2rayn-
                // профилей не доходил; теперь правило едино для всех, а условие
                // его применения (наличие сертификата) не изменилось.
                applyCertPolicies(allConfigs.map { it.profile }, subItem)
                commitProfiles(
                    configs = allConfigs,
                    subid = subid,
                    append = append,
                )
            }

            return allConfigs.size
        } catch (e: ProfileStorageException) {
            throw e
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "Failed to parse batch config", e)
        }
        return 0
    }

    /**
     * Применяет политики сертификатов подписки в СТРОГОМ порядке.
     *
     * Требование владельца: если включён свитч автополучения отпечатка, то при
     * обновлении/добавлении подписки каждый профиль, у которого отпечатка ещё
     * НЕТ и протокол его поддерживает, получает отпечаток той же функцией, что
     * стоит за кнопкой «Получить отпечаток сертификата» в редакторе профиля.
     * Сертификат, пришедший вместе с подпиской, лучше автоматически полученного:
     * он НИКОГДА не перезаписывается (гейт в [SubscriptionCertPolicy]).
     *
     * Порядок:
     *  1. проход получения отпечатков (только для профилей без сертификата);
     *  2. проход авто-allowInsecure — ПОСЛЕ первого, чтобы свежий отпечаток
     *     тоже включил пропуск проверки сертификата.
     *
     * Оба свитча независимы: выключенный не делает ничего. Сетевые запросы
     * идут последовательно и с таймаутом внутри менеджера отпечатков; сбой
     * одного профиля не мешает остальным и не роняет обновление подписки.
     * Вызывается из фонового потока (Dispatchers.IO у всех вызывающих путей).
     *
     * @param profiles профили одной подписки, уже разобранные парсерами.
     * @param subItem настройки подписки (null — политик нет, поведение прежнее).
     */
    private fun applyCertPolicies(profiles: List<ProfileItem>, subItem: SubscriptionItem?) {
        val autoFetch = subItem?.autoFetchCertSha256 == true
        val autoInsecure = subItem?.autoSetInsecureWhenSha256Present == true
        if (!autoFetch && !autoInsecure) return

        // НАДЁЖНОСТЬ: получение отпечатка — это СЕТЬ, которой на этом пути раньше
        // не было. Ни одна её ошибка (таймаут, сбой DNS/рукопожатия, UnsatisfiedLink,
        // неожиданное исключение) не имеет права сорвать обновление подписки:
        // профили обязаны сохраниться, как и до появления этой функции. Поэтому
        // каждый профиль изолирован своим try/catch, а вся политика — внешним:
        // при любом раскладе управление возвращается вызывающему коду, который
        // следом вызывает commitProfiles.
        try {
            // Шаг 1: добор недостающих отпечатков. Профили с сертификатом подписки
            // не опрашиваются вообще — сеть не тратится и значение не перезаписывается.
            if (autoFetch) {
                // МАРШРУТ (требование владельца 20.11: как у проверки обновлений,
                // загрузчика, geo-файлов и самого обновления подписки). Резолвится
                // ОДИН раз на подписку: профиль за минуту обновления не сменится,
                // а проба порта на каждый профиль дала бы шторм подключений.
                val route = ActiveProfileRoute.resolve()
                val fetchRoute = SubscriptionCertPolicy.decideFetchRoute(
                    // subItem здесь гарантированно не-null: autoFetch == true возможно
                    // только при subItem != null (см. guard выше), компилятор это видит
                    // (smart cast), поэтому безопасный вызов не нужен.
                    viaProfileEnabled = subItem.autoFetchCertViaProfile,
                    portListening = route.mode == ActiveProfileRoute.Mode.LOCAL_HTTP_PROXY,
                    tunnelOnly = route.tunnelOnly,
                    profileRunning = route.profileRunning,
                )
                ActiveProfileRoute.log("Subscription cert fetch (${profiles.size} profiles)", route)
                LogUtil.i(AppConfig.TAG, "Subscription cert fetch route: $fetchRoute")
                if (fetchRoute == SubscriptionCertPolicy.FetchRoute.SKIP) {
                    // Свитч «через профиль» включён, а пригодного маршрута нет.
                    // Прямо не идём: обошли бы профиль, а в ограничительной сети
                    // сертификат, снятый в обход профиля, может быть подменённым.
                    LogUtil.w(
                        AppConfig.TAG,
                        "Subscription cert fetch skipped: profile route required but unavailable"
                    )
                } else {
                    val proxyRoute = if (fetchRoute == SubscriptionCertPolicy.FetchRoute.VIA_PROFILE) {
                        TlsCertFetcher.ProxyRoute(
                            host = route.httpHost,
                            port = route.httpPort,
                            username = route.proxyUsername,
                            password = route.proxyPassword,
                        )
                    } else {
                        null
                    }
                    // Один и тот же сервер в подписке встречается много раз (разные
                    // порты/протоколы/пароли). Отпечаток зависит от адреса, порта и SNI,
                    // поэтому опрашиваем каждый эндпоинт ОДИН раз за обновление. Кэш
                    // живёт только в этом вызове: между обновлениями ничего не кэшируется,
                    // смена сертификата сервера будет замечена при следующем обновлении.
                    // Неудача тоже запоминается, чтобы не долбить мёртвый хост по кругу.
                    val fetched = HashMap<String, String?>()
                    profiles.forEach { profile ->
                        try {
                            if (!SubscriptionCertPolicy.shouldFetchCertificate(profile, autoFetch)) {
                                return@forEach
                            }
                            // План попыток зависит ещё и от протокола: QUIC не
                            // туннелируется через HTTP CONNECT, поэтому для него
                            // единственный маршрут — прямой (иначе лог врал бы
                            // «via VIA_PROFILE», как в первой версии).
                            val attempts = SubscriptionCertPolicy.planFetchAttempts(
                                route = fetchRoute,
                                isQuic = CertificateFingerprintManager.usesQuicFor(profile),
                            )
                            val key = attempts.joinToString("+") { it.label } +
                                "|" + SubscriptionCertPolicy.endpointKey(profile)
                            val sha256 = if (fetched.containsKey(key)) {
                                fetched[key]
                            } else {
                                val value = CertificateFingerprintManager.fetchWithRoute(
                                    profile = profile,
                                    proxyRoute = proxyRoute,
                                    attempts = attempts,
                                )
                                fetched[key] = value
                                value
                            }
                            if (SubscriptionCertPolicy.applyFetchedCertificate(profile, sha256)) {
                                LogUtil.i(
                                    AppConfig.TAG,
                                    "Subscription cert fetched for ${profile.remarks} " +
                                        "(${profile.configType}) via ${attempts.first().label}"
                                )
                            } else if (sha256 == null) {
                                // Видимый в логе отказ со ВСЕМИ сделанными попытками
                                // (первая версия фичи молчала — владелец не мог
                                // понять, почему сертификатов нет) И с вероятной
                                // причиной в этой же строке: раньше причина
                                // уходила только в строку «no result after N
                                // attempt(s)», а «NOT fetched» выглядела как
                                // поломка функции (вещдок лога 22.11.2026).
                                LogUtil.w(
                                    AppConfig.TAG,
                                    "Subscription cert NOT fetched for ${profile.remarks} " +
                                        "(${profile.configType}, ${profile.server}:${profile.serverPort}) " +
                                        "tried: ${attempts.joinToString("+") { it.label }}" +
                                        CertificateFingerprintManager.failureHintFor(profile, attempts)
                                )
                            }
                        } catch (e: Exception) {
                            // Функция получения отпечатка сама глотает свои ошибки; этот
                            // catch — страховка на случай непредвиденного, чтобы один
                            // профиль не сорвал ни остальные профили, ни сохранение.
                            LogUtil.e(AppConfig.TAG, "Subscription cert fetch failed: ${profile.remarks}", e)
                        }
                    }
                }
            }

            // Шаг 2: авто-allowInsecure — строго ПОСЛЕ получения отпечатков.
            if (autoInsecure) {
                profiles.forEach { profile ->
                    try {
                        SubscriptionCertPolicy.applyAutoInsecure(profile, autoInsecure)
                    } catch (e: Exception) {
                        LogUtil.e(AppConfig.TAG, "Auto-allowInsecure failed: ${profile.remarks}", e)
                    }
                }
            }
        } catch (e: Exception) {
            // Последняя линия защиты: политика сертификатов НИКОГДА не мешает
            // сохранению подписки. Профили уйдут в хранилище как есть.
            LogUtil.e(AppConfig.TAG, "applyCertPolicies aborted, saving profiles as-is", e)
        }
    }

    /**
     * Commits parsed profiles before removing the profiles they replace.
     *
     * @param configs The parsed profiles to save.
     * @param subid The subscription ID.
     * @param append Whether to append to the existing server list.
     */
    private fun commitProfiles(
        configs: List<ParsedProfile>,
        subid: String,
        append: Boolean,
    ) {
        val keyToProfile = linkedMapOf<String, ProfileItem>()
        val rawConfigs = mutableMapOf<String, String>()

        configs.forEach { parsed ->
            val key = Utils.getUuid()
            keyToProfile[key] = parsed.profile
            parsed.rawConfig?.let { raw -> rawConfigs[key] = raw }
        }

        MmkvManager.saveServerProfiles(
            profiles = keyToProfile,
            rawConfigs = rawConfigs,
            subscriptionId = subid,
            append = append,
        )
    }

    /**
     * Parses a custom configuration server.
     *
     * @param server The server string.
     * @param subid The subscription ID.
     * @param append Whether to append the configurations.
     * @return The number of configurations parsed.
     */
    private fun parseCustomConfigServer(server: String?, subid: String, append: Boolean): Int {
        if (server == null) {
            return 0
        }
        val trimmed = server.trim()
        if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
            try {
                val serverList: Array<Any> = if (trimmed.startsWith("[")) {
                    JsonUtil.fromJson(trimmed, Array<Any>::class.java) ?: arrayOf()
                } else {
                    arrayOf(JsonUtil.fromJson(trimmed, Any::class.java) ?: return 0)
                }

                if (serverList.isNotEmpty()) {
                    val configs = serverList.reversed().map { srv ->
                        val config = CustomFmt.parse(JsonUtil.toJson(srv))
                        config.subscriptionId = subid
                        config.description = generateDescription(config)
                        ParsedProfile(
                            profile = config,
                            rawConfig = JsonUtil.toJsonPretty(srv) ?: "",
                        )
                    }
                    // Тот же выверенный порядок, что и для ссылочных профилей:
                    // отпечатки добираем до авто-allowInsecure и до сохранения.
                    applyCertPolicies(configs.map { it.profile }, MmkvManager.decodeSubscription(subid))
                    commitProfiles(configs, subid, append)
                    return configs.size
                }
            } catch (e: ProfileStorageException) {
                throw e
            } catch (e: Exception) {
                LogUtil.e(AppConfig.TAG, "Failed to parse custom config server JSON array", e)
            }

            try {
                // For compatibility
                val config = CustomFmt.parse(trimmed)
                config.subscriptionId = subid
                config.description = generateDescription(config)
                applyCertPolicies(listOf(config), MmkvManager.decodeSubscription(subid))
                commitProfiles(
                    configs = listOf(ParsedProfile(config, trimmed)),
                    subid = subid,
                    append = append,
                )
                return 1
            } catch (e: ProfileStorageException) {
                throw e
            } catch (e: Exception) {
                LogUtil.e(AppConfig.TAG, "Failed to parse custom config server as single config", e)
            }
            return 0
        } else if (!server.contains("outbounds") && server.contains("protocol")) {
            try {
                val (config, rawOutbound) = CustomOutboundFmt.parse(server)
                config.subscriptionId = subid
                config.description = generateDescription(config)
                applyCertPolicies(listOf(config), MmkvManager.decodeSubscription(subid))
                commitProfiles(
                    configs = listOf(ParsedProfile(config, rawOutbound)),
                    subid = subid,
                    append = append,
                )
                return 1
            } catch (e: ProfileStorageException) {
                throw e
            } catch (e: Exception) {
                LogUtil.e(AppConfig.TAG, "Failed to parse custom outbound", e)
            }
            return 0
        } else if (server.startsWith("[Interface]") && server.contains("[Peer]")) {
            try {
                val config = WireguardFmt.parseWireguardConfFile(server)
                config.subscriptionId = subid
                config.description = generateDescription(config)
                applyCertPolicies(listOf(config), MmkvManager.decodeSubscription(subid))
                commitProfiles(
                    configs = listOf(ParsedProfile(config, server)),
                    subid = subid,
                    append = append,
                )
                return 1
            } catch (e: ProfileStorageException) {
                throw e
            } catch (e: Exception) {
                LogUtil.e(AppConfig.TAG, "Failed to parse WireGuard config file", e)
            }
            return 0
        } else {
            return 0
        }
    }

    /**
     * Parses the configuration from a QR code or string.
     * Only parses and returns ProfileItem, does not save.
     *
     * @param str The configuration string.
     * @param subid The subscription ID.
     * @param subItem The subscription item.
     * @return The parsed ProfileItem or null if parsing fails or filtered out.
     */
    private fun parseConfig(
        str: String?,
        subid: String,
        subItem: SubscriptionItem?
    ): ProfileItem? {
        try {
            if (str == null || TextUtils.isEmpty(str)) {
                return null
            }

            val config = configFmtParsers.firstNotNullOfOrNull { (scheme, parser) ->
                if (str.startsWith(scheme)) parser(str) else null
            }

            if (config == null) {
                return null
            }

            // Обратная совместимость: старые ссылки несут шум только в fm.
            // Восстанавливаем явное поле шума, чтобы редактор показал его
            // сразу после импорта (парсеры новых ссылок делают это сами).
            if (config.noisesJson.isNullOrBlank() && !config.finalMask.isNullOrBlank()) {
                runCatching {
                    val (noises, fm) = NoiseProfileUtil.syncProfileFields(null, config.finalMask)
                    config.noisesJson = noises
                    config.finalMask = fm
                }
            }

            // Apply filter
            if (subItem?.filter.isNotNullEmpty() && config.remarks.isNotNullEmpty()) {
                val matched = Regex(pattern = subItem?.filter.orEmpty())
                    .containsMatchIn(input = config.remarks)
                if (!matched) return null
            }

            // Авто-allowInsecure применяется НЕ здесь, а после прохода получения
            // отпечатков (см. applyCertPolicies): иначе профиль, у которого
            // отпечаток будет получен сетевой функцией, остался бы с проверкой
            // сертификата. Условие применения не изменено и живёт в чистой
            // SubscriptionCertPolicy.applyAutoInsecure.

            config.subscriptionId = subid
            config.description = generateDescription(config)

            return config
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "Failed to parse config", e)
            return null
        }
    }

    /**
     * Updates the configuration via all subscriptions.
     *
     * @return Detailed result of the subscription update operation.
     */
    fun updateConfigViaSubAll(): SubscriptionUpdateResult {
        return try {
            val subscriptions = MmkvManager.decodeSubscriptions()
            subscriptions.fold(SubscriptionUpdateResult()) { acc, subscription ->
                acc + updateConfigViaSub(subscription)
            }
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "Failed to update config via all subscriptions", e)
            SubscriptionUpdateResult()
        }
    }

    /**
     * Fetches subscription content, retrying transient network failures.
     *
     * Restrictive networks and middleboxes intermittently reset the TLS
     * handshake to subscription endpoints (observed in the field as
     * SSLHandshakeException / EOFException / ConnectException on an otherwise
     * healthy profile). Without retries a single dropped handshake fails the
     * whole subscription update, which users experience as "the update works
     * only sometimes".
     *
     * @param attempts total number of tries, including the first one.
     * @param fetch one network attempt returning the body or throwing.
     * @return the fetched body, or an empty string when every attempt failed.
     */
    private fun fetchWithRetry(
        attempts: Int,
        fetch: (Int) -> String
    ): String {
        var lastError: Exception? = null
        for (attempt in 1..attempts) {
            try {
                return fetch(attempt)
            } catch (e: Exception) {
                lastError = e
                val transient = e is IOException || e is SSLException
                LogUtil.w(
                    AppConfig.TAG,
                    "Subscription fetch attempt $attempt/$attempts failed: ${e.message}"
                )
                if (!transient || attempt == attempts) break
                try {
                    // Потолок 30 с вместо 6 с: обрыв TLS у провайдера длится
                    // минутами, и частые повторы только тратят попытки.
                    Thread.sleep(minOf(2000L * attempt, 30_000L))
                } catch (_: InterruptedException) {
                    break
                }
            }
        }
        lastError?.let { throw it }
        return ""
    }

    /**
     * Updates the configuration via a subscription.
     *
     * @param it The subscription item.
     * @return Subscription update result.
     */
    fun updateConfigViaSub(it: SubscriptionCache): SubscriptionUpdateResult {
        try {
            // Check if disabled
            if (!it.subscription.enabled) {
                return SubscriptionUpdateResult(skipCount = 1)
            }

            // Validate subscription info
            if (TextUtils.isEmpty(it.guid)
                || TextUtils.isEmpty(it.subscription.remarks)
                || TextUtils.isEmpty(it.subscription.url)
            ) {
                return SubscriptionUpdateResult(skipCount = 1)
            }

            val url = HttpUtil.toIdnUrl(it.subscription.url)
            if (!Utils.isValidUrl(url)) {
                return SubscriptionUpdateResult(failureCount = 1)
            }
            if (!it.subscription.allowInsecureUrl) {
                if (!Utils.isValidSubUrl(url)) {
                    return SubscriptionUpdateResult(failureCount = 1)
                }
            }
            LogUtil.i(AppConfig.TAG, url)
            val userAgent = it.subscription.userAgent
            val requestHeaders = it.subscription.requestHeaders
            // Resolve the network path once, the same way the update checker does.
            // Probing only the loopback HTTP port used to misreport the state in
            // VPN-tun and root modes, where that inbound may not exist even though
            // the profile is active and already carrying the app's traffic.
            val route = ActiveProfileRoute.resolve()
            ActiveProfileRoute.log("Subscription update '${it.subscription.remarks}'", route)
            val httpHost = route.httpHost
            val proxyUsername = route.proxyUsername
            val proxyPassword = route.proxyPassword
            val httpPort = route.httpPort

            if (it.subscription.updateViaActiveProxy) {
                when (route.mode) {
                    ActiveProfileRoute.Mode.NONE -> {
                        AngApplication.application.toast(R.string.toast_requires_active_proxy)
                        LogUtil.w(AppConfig.TAG, "Subscription requires an active profile, but none is running")
                        return SubscriptionUpdateResult(failureCount = 1)
                    }
                    ActiveProfileRoute.Mode.PROFILE_WITHOUT_LOCAL_PROXY -> {
                        // Профиль работает, но loopback HTTP inbound не поднят.
                        // Идти напрямую здесь НЕЛЬЗЯ: приложение исключено из
                        // собственного туннеля, поэтому прямой запрос обошёл бы профиль.
                        AngApplication.application.toast(R.string.toast_requires_active_proxy_no_local_proxy)
                        LogUtil.w(AppConfig.TAG, "Subscription requires the local proxy, but it is not listening")
                        return SubscriptionUpdateResult(failureCount = 1)
                    }
                    ActiveProfileRoute.Mode.TUNNEL_DIRECT -> {
                        // Профиль FPTN: системный TUN, приложение внутри него.
                        // httpPort == 0, запрос пойдёт напрямую - и физически
                        // пройдёт через туннель профиля, как и требуется.
                        LogUtil.i(AppConfig.TAG, "Subscription update via profile TUN (direct socket is tunneled)")
                    }
                    ActiveProfileRoute.Mode.LOCAL_HTTP_PROXY -> Unit
                }
            }

            // Account info (traffic, expiry, support link) the panel sends in the response headers.
            var usageInfo: SubscriptionUsageInfo? = null
            val captureUsageInfo: (Headers) -> Unit = { headers ->
                usageInfo = SubscriptionInfoParser.parse(
                    userInfo = headers["Subscription-Userinfo"],
                    profileTitle = headers["Profile-Title"],
                    supportUrl = headers["Support-Url"],
                    webPageUrl = headers["Profile-Web-Page-Url"],
                )
            }

            var configText = try {
                fetchWithRetry(SUBSCRIPTION_FETCH_ATTEMPTS) { _ ->
                    HttpUtil.getUrlContentWithUserAgent(
                        UrlContentRequest(
                            url = url,
                            userAgent = userAgent,
                            requestHeaders = requestHeaders,
                            timeout = 15000,
                            httpHost = httpHost,
                            httpPort = httpPort,
                            proxyUsername = proxyUsername,
                            proxyPassword = proxyPassword
                        ),
                        captureUsageInfo
                    )
                }
            } catch (e: Exception) {
                LogUtil.e(AppConfig.ANG_PACKAGE, "Update subscription: proxy not ready or other error", e)
                if (it.subscription.updateViaActiveProxy) {
                    // Точная причина вместо общего «Proxy Error»: обрыв TLS у
                    // провайдера и мёртвый профиль выглядят одинаково, но лечатся по-разному.
                    val reason = e.message?.takeIf { m -> m.isNotBlank() } ?: e.javaClass.simpleName
                    AngApplication.application.toast(
                        "Подписка '${it.subscription.remarks}' не обновилась после $SUBSCRIPTION_FETCH_ATTEMPTS попыток: $reason. Повторите позже"
                    )
                }
                ""
            }
            if (configText.isEmpty() && !it.subscription.updateViaActiveProxy) {
                configText = try {
                    fetchWithRetry(SUBSCRIPTION_FETCH_ATTEMPTS) { _ ->
                        HttpUtil.getUrlContentWithUserAgent(
                            UrlContentRequest(
                                url = url,
                                userAgent = userAgent,
                                requestHeaders = requestHeaders
                            ),
                            captureUsageInfo
                        )
                    }
                } catch (e: Exception) {
                    LogUtil.e(AppConfig.TAG, "Update subscription: Failed to get URL content with user agent", e)
                    ""
                }
            }
            if (configText.isEmpty()) {
                return SubscriptionUpdateResult(failureCount = 1)
            }

            // Per-subscription content switches: decode base64 blobs and/or turn
            // custom JSON configs into regular share links before parsing.
            val preparedText = SubscriptionContentConverter.convert(
                content = configText,
                decodeBase64 = it.subscription.decodeBase64ToText,
                customToLinks = it.subscription.convertCustomToLinks,
                keepBalancers = it.subscription.keepBalancersCustom,
            )

            val count = parseConfigViaSub(preparedText, it.guid, false)
            if (count > 0) {
                it.subscription.lastUpdated = System.currentTimeMillis()
                // Replaced on every successful update so the box disappears if the panel stops sending the headers.
                it.subscription.usageInfo = usageInfo
                MmkvManager.encodeSubscription(it.guid, it.subscription)
                LogUtil.i(AppConfig.TAG, "Subscription updated: ${it.subscription.remarks}, $count configs")
                return SubscriptionUpdateResult(
                    configCount = count,
                    successCount = 1
                )
            } else {
                // Got response but no valid configs parsed
                return SubscriptionUpdateResult(failureCount = 1)
            }
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "Failed to update config via subscription", e)
            return SubscriptionUpdateResult(failureCount = 1)
        }
    }

    /**
     * Removes invalid server configurations for a subscription.
     *
     * Возвращает число удалённых профилей: вызывающему (авто-удаление после
     * теста в [com.v2ray.ang.service.CoreTestService]) нужно писать в лог
     * честное количество, а не «-1/неизвестно». Добавление возвращаемого типа к
     * функции, раньше возвращавшей Unit, обратно совместимо: прежние вызовы
     * выражением-оператором продолжают компилироваться.
     *
     * @param subId The subscription ID.
     * @return число удалённых профилей (с `testDelayMillis < 0`).
     */
    fun removeInvalidServer(subId: String): Int {
        val serverList = MmkvManager.decodeServerList(subId)
        val invalidServers = serverList.filter {
            val aff = MmkvManager.decodeServerAffiliationInfo(it)
            aff != null && aff.testDelayMillis < 0L
        }
        MmkvManager.removeServers(invalidServers, subId)
        return invalidServers.size
    }

    /**
     * Sorts servers by test results for a subscription.
     *
     * @param subId The subscription ID.
     */
    fun sortByTestResultsForSub(subId: String) {
        val serverList = MmkvManager.decodeServerList(subId)
        if (serverList.isEmpty()) return

        val sorted = serverList
            .map { guid ->
                val delay =
                    MmkvManager.decodeServerAffiliationInfo(guid)?.testDelayMillis ?: 0L
                guid to if (delay <= 0L) Long.MAX_VALUE else delay
            }
            .sortedBy { it.second }
            .map { it.first }
            .toMutableList()
        MmkvManager.encodeServerList(sorted, subId)
    }

    /**
     * Sorts servers by download speed results for a subscription.
     * Faster profiles first; untested (0) and failed (-1) sink to the bottom.
     *
     * @param subId The subscription ID.
     */
    fun sortBySpeedResultsForSub(subId: String) {
        val serverList = MmkvManager.decodeServerList(subId)
        if (serverList.isEmpty()) return

        val sorted = serverList
            .map { guid ->
                val speed =
                    MmkvManager.decodeServerAffiliationInfo(guid)?.testSpeedBytesPerSec ?: 0L
                guid to if (speed <= 0L) Long.MIN_VALUE else speed
            }
            .sortedByDescending { it.second }
            .map { it.first }
            .toMutableList()
        MmkvManager.encodeServerList(sorted, subId)
    }

    /**
     * Parses the configuration via a subscription.
     *
     * @param server The server string.
     * @param subid The subscription ID.
     * @param append Whether to append the configurations.
     * @return The number of configurations parsed.
     */
    private fun parseConfigViaSub(server: String?, subid: String, append: Boolean): Int {
        var count = parseBatchConfig(Utils.decode(server), subid, append)
        if (count <= 0) {
            count = parseBatchConfig(server, subid, append)
        }
        if (count <= 0) {
            count = parseCustomConfigServer(server, subid, append)
        }
        return count
    }

    /**
     * Imports a URL as a subscription.
     *
     * @param url The URL.
     * @return The number of subscriptions imported.
     */
    private fun importUrlAsSubscription(url: String): Int {
        val subscriptions = MmkvManager.decodeSubscriptions()
        subscriptions.forEach {
            if (it.subscription.url == url) {
                return 0
            }
        }
        val uri = URI(Utils.fixIllegalUrl(url))
        val subItem = SubscriptionItem()
        subItem.remarks = uri.fragment ?: "import sub"
        subItem.url = url
        MmkvManager.encodeSubscription("", subItem)
        return 1
    }

    /** Generates a description for the profile.
     *
     * @param profile The profile item.
     * @return The generated description.
     */
    fun generateDescription(profile: ProfileItem): String {
        // Hide xxx:xxx:***/xxx.xxx.xxx.***
        val server = profile.server
        val port = profile.serverPort
        if (server.isNullOrBlank() && port.isNullOrBlank()) return ""

        val addrPart = server?.let {
            if (it.contains(":"))
                it.split(":").take(2).joinToString(":", postfix = ":***")
            else
                it.split('.').dropLast(1).joinToString(".", postfix = ".***")
        } ?: ""

        return "$addrPart : ${port ?: ""}"
    }
}
