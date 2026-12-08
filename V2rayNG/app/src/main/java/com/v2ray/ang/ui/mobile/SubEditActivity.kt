package com.v2ray.ang.ui.mobile

import android.os.Bundle
import androidx.activity.viewModels
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.v2ray.ang.AppConfig
import com.v2ray.ang.R
import com.v2ray.ang.dto.entities.SubscriptionItem
import com.v2ray.ang.extension.toLongEx
import com.v2ray.ang.handler.MmkvManager
import com.v2ray.ang.ui.mobile.base.BaseComponentActivity
import com.v2ray.ang.ui.mobile.compose.AppTopBar
import com.v2ray.ang.ui.mobile.compose.DeleteConfirmDialog
import com.v2ray.ang.ui.mobile.compose.FormTextField
import com.v2ray.ang.ui.mobile.compose.NavigationBarsSpacer
import com.v2ray.ang.ui.mobile.compose.ServerSelectListDialog
import com.v2ray.ang.ui.mobile.compose.SettingsSwitchItem
import com.v2ray.ang.ui.mobile.compose.verticalScrollbar
import com.v2ray.ang.util.Utils
import com.v2ray.ang.vm.SubEditViewModel
import kotlinx.coroutines.launch
import android.text.TextUtils
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.width
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.platform.LocalContext
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.extension.toast
import com.v2ray.ang.extension.toastSuccess
import com.v2ray.ang.handler.SettingsChangeManager
import com.v2ray.ang.handler.SettingsManager
import com.v2ray.ang.handler.SubscriptionUpdater
import com.v2ray.ang.util.SubLinkDecoder
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

class SubEditActivity : BaseComponentActivity() {
    private val viewModel: SubEditViewModel by viewModels()

    private val editSubId by lazy { intent.getStringExtra("subId").orEmpty() }
    private lateinit var suggestions: List<String>
    private lateinit var subItem: SubscriptionItem

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        observeViewModel()

        suggestions = viewModel.getProfileSuggestions()
        subItem = viewModel.loadSubscription(editSubId)
    }

    private fun observeViewModel() {
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                viewModel.viewModelEvent.collect { event ->
                    when (event) {
                        is SubEditViewModel.SubEditViewModelEvent.SaveSuccess,
                        is SubEditViewModel.SubEditViewModelEvent.DeleteSuccess -> {
                            finish()
                        }
                    }
                }
            }
        }
    }

    @Composable
    override fun ScreenContent() {
        SubEditScreen(
            editSubId = editSubId,
            initial = subItem,
            profileSuggestions = suggestions,
            onBackClick = { finish() },
            onSave = { item -> viewModel.saveSubscription(editSubId, item) },
            onDelete = { viewModel.deleteSubscription(editSubId) }
        )
    }
}

@Composable
fun SubEditScreen(
    editSubId: String,
    initial: SubscriptionItem,
    profileSuggestions: List<String>,
    onBackClick: () -> Unit,
    onSave: (SubscriptionItem) -> Unit,
    onDelete: () -> Unit
) {
    var remarks by rememberSaveable { mutableStateOf(initial.remarks.orEmpty()) }
    var isRemarksError by rememberSaveable { mutableStateOf(false) }
    var url by rememberSaveable { mutableStateOf(initial.url.orEmpty()) }
    var isUrlError by rememberSaveable { mutableStateOf(false) }
    var userAgent by rememberSaveable { mutableStateOf(initial.userAgent.orEmpty()) }
    var requestHeaders by rememberSaveable { mutableStateOf(initial.requestHeaders.orEmpty()) }
    var filter by rememberSaveable { mutableStateOf(initial.filter ?: "") }
    var enabled by rememberSaveable { mutableStateOf(initial.enabled) }
    var autoUpdate by rememberSaveable { mutableStateOf(initial.autoUpdate) }
    var updateInterval by rememberSaveable { mutableStateOf(initial.updateInterval.toString()) }
    var isUpdateIntervalError by rememberSaveable { mutableStateOf(false) }
    var allowInsecureUrl by rememberSaveable { mutableStateOf(initial.allowInsecureUrl) }
    var decodeBase64ToText by rememberSaveable { mutableStateOf(initial.decodeBase64ToText) }
    var convertCustomToLinks by rememberSaveable { mutableStateOf(initial.convertCustomToLinks) }
    var keepBalancersCustom by rememberSaveable { mutableStateOf(initial.keepBalancersCustom) }
    var autoSetInsecureWhenSha256Present by rememberSaveable { mutableStateOf(initial.autoSetInsecureWhenSha256Present) }
    var autoFetchCertSha256 by rememberSaveable { mutableStateOf(initial.autoFetchCertSha256) }
    var autoFetchCertViaProfile by rememberSaveable { mutableStateOf(initial.autoFetchCertViaProfile) }
    var updateViaActiveProxy by rememberSaveable { mutableStateOf(initial.updateViaActiveProxy) }
    var prevProfile by rememberSaveable { mutableStateOf(initial.prevProfile ?: "") }
    var nextProfile by rememberSaveable { mutableStateOf(initial.nextProfile ?: "") }

    fun decodeLink() {
        val raw = url
        if (raw.isBlank()) {
            context.toast(R.string.sub_link_not_supported)
            return
        }
        scope.launch(Dispatchers.Default) {
            // RSA-4096 в happ://crypt5 — считаем вне главного потока.
            val result = SubLinkDecoder.decode(raw)
            withContext(Dispatchers.Main) {
                when (result) {
                    is SubLinkDecoder.Result.Success -> {
                        url = result.url
                        context.toastSuccess(R.string.sub_link_decoded)
                    }

                    SubLinkDecoder.Result.AlreadyPlain ->
                        context.toast(R.string.sub_link_already_plain)

                    is SubLinkDecoder.Result.Failed ->
                        context.toast(result.messageRes)
                }
            }
        }
    }

    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var showDeleteConfirm by rememberSaveable { mutableStateOf(false) }
    var showPrevProfileDialog by rememberSaveable { mutableStateOf(false) }
    var showNextProfileDialog by rememberSaveable { mutableStateOf(false) }
    val confirmRemove = MmkvManager.decodeSettingsBool(AppConfig.PREF_CONFIRM_REMOVE, false)
    val scrollState = rememberScrollState()

    fun buildSubItem(): SubscriptionItem {
        val subItem = MmkvManager.decodeSubscription(editSubId) ?: SubscriptionItem()
        subItem.remarks = remarks
        subItem.url = url
        subItem.userAgent = userAgent
        subItem.requestHeaders = requestHeaders
        subItem.filter = filter
        subItem.enabled = enabled
        subItem.autoUpdate = autoUpdate
        subItem.updateInterval = updateInterval.toLongEx()
        subItem.prevProfile = prevProfile
        subItem.nextProfile = nextProfile
        subItem.allowInsecureUrl = allowInsecureUrl
        subItem.decodeBase64ToText = decodeBase64ToText
        subItem.convertCustomToLinks = convertCustomToLinks
        subItem.keepBalancersCustom = keepBalancersCustom
        subItem.autoSetInsecureWhenSha256Present = autoSetInsecureWhenSha256Present
        subItem.autoFetchCertSha256 = autoFetchCertSha256
        subItem.autoFetchCertViaProfile = autoFetchCertViaProfile
        subItem.updateViaActiveProxy = updateViaActiveProxy
        return subItem
    }

    Scaffold(
        contentWindowInsets = WindowInsets(0),
        topBar = {
            AppTopBar(
                title = stringResource(R.string.title_sub_setting),
                onBackClick = onBackClick,
                actions = {
                    if (editSubId.isNotEmpty()) {
                        IconButton(onClick = {
                            if (confirmRemove) showDeleteConfirm = true else onDelete()
                        }) {
                            Icon(painterResource(R.drawable.ic_delete_24dp), contentDescription = stringResource(R.string.acc_delete))
                        }
                    }
                    IconButton(onClick = {
                        val remarksErr = remarks.isBlank()
                        val urlErr = url.isNotEmpty() && (
                                !Utils.isValidUrl(url) || (!Utils.isValidSubUrl(url) && !allowInsecureUrl)
                                )
                        val intervalErr = autoUpdate && updateInterval.toLongEx() < AppConfig.SUBSCRIPTION_MIN_INTERVAL_MINUTES

                        isRemarksError = remarksErr
                        isUrlError = urlErr
                        isUpdateIntervalError = intervalErr

                        val hasError = remarksErr || urlErr || intervalErr
                        if (!hasError) {
                            onSave(buildSubItem())
                        }
                    }) {
                        Icon(painterResource(R.drawable.ic_fab_check), contentDescription = stringResource(R.string.acc_save))
                    }
                }
            )
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .imePadding()
                .verticalScroll(scrollState)
                .verticalScrollbar(scrollState)
                .padding(vertical = 8.dp)
                .padding(bottom = 36.dp)
        ) {
            FormTextField(
                label = stringResource(R.string.sub_setting_remarks),
                value = remarks,
                onValueChange = { remarks = it },
                isError = isRemarksError
            )
            Box {
                FormTextField(
                    stringResource(R.string.sub_setting_url), url, { url = it },
                    modifier = Modifier.fillMaxWidth().padding(end = 64.dp)
                )
                Box(
                    modifier = Modifier.width(80.dp).align(Alignment.CenterEnd),
                    contentAlignment = Alignment.Center
                ) {
                    // Разворачивает happ://crypt5/... и другие обёртки в обычный URL.
                    IconButton(onClick = { decodeLink() }) {
                        Icon(
                            painterResource(R.drawable.ic_decrypt_24dp),
                            contentDescription = stringResource(R.string.acc_decrypt_link)
                        )
                    }
                }
            }
            FormTextField(stringResource(R.string.sub_setting_user_agent), userAgent, { userAgent = it })
            FormTextField(stringResource(R.string.sub_setting_request_headers), requestHeaders, { requestHeaders = it })
            FormTextField(stringResource(R.string.sub_setting_filter), filter, { filter = it })
            SettingsSwitchItem(
                title = stringResource(R.string.sub_setting_enable),
                checked = enabled,
                onCheckedChange = { enabled = it }
            )

            SettingsSwitchItem(
                title = stringResource(R.string.sub_auto_update),
                checked = autoUpdate,
                onCheckedChange = { autoUpdate = it }
            )

            FormTextField(
                label = stringResource(R.string.title_pref_auto_update_interval),
                value = updateInterval,
                onValueChange = { updateInterval = it },
                keyboardType = KeyboardType.Number,
                isError = isUpdateIntervalError,
                supportingText = if (isUpdateIntervalError) stringResource(R.string.toast_invalid_update_interval) else null
            )

            SettingsSwitchItem(
                title = stringResource(R.string.sub_allow_insecure_url),
                checked = allowInsecureUrl,
                onCheckedChange = { allowInsecureUrl = it }
            )
            SettingsSwitchItem(
                title = stringResource(R.string.sub_decode_base64_to_text),
                summary = stringResource(R.string.sub_decode_base64_to_text_tip),
                checked = decodeBase64ToText,
                onCheckedChange = { decodeBase64ToText = it }
            )
            SettingsSwitchItem(
                title = stringResource(R.string.sub_convert_custom_to_links),
                summary = stringResource(R.string.sub_convert_custom_to_links_tip),
                checked = convertCustomToLinks,
                onCheckedChange = { convertCustomToLinks = it }
            )
            SettingsSwitchItem(
                title = stringResource(R.string.sub_keep_balancers_custom),
                summary = stringResource(R.string.sub_keep_balancers_custom_tip),
                checked = keepBalancersCustom && convertCustomToLinks,
                enabled = convertCustomToLinks,
                onCheckedChange = { keepBalancersCustom = it }
            )
            SettingsSwitchItem(
                title = stringResource(R.string.sub_auto_fetch_cert_sha256),
                summary = stringResource(R.string.sub_auto_fetch_cert_sha256_tip),
                checked = autoFetchCertSha256,
                onCheckedChange = { autoFetchCertSha256 = it }
            )
            SettingsSwitchItem(
                title = stringResource(R.string.sub_auto_fetch_cert_via_profile),
                summary = stringResource(R.string.sub_auto_fetch_cert_via_profile_tip),
                checked = autoFetchCertViaProfile && autoFetchCertSha256,
                enabled = autoFetchCertSha256,
                onCheckedChange = { autoFetchCertViaProfile = it }
            )
            SettingsSwitchItem(
                title = stringResource(R.string.sub_auto_set_insecure_when_sha256_present),
                summary = stringResource(R.string.sub_auto_set_insecure_when_sha256_present_tip),
                checked = autoSetInsecureWhenSha256Present,
                onCheckedChange = { autoSetInsecureWhenSha256Present = it }
            )
            SettingsSwitchItem(
                title = stringResource(R.string.sub_update_via_active_proxy),
                summary = stringResource(R.string.sub_update_via_active_proxy_tip),
                checked = updateViaActiveProxy,
                onCheckedChange = { updateViaActiveProxy = it }
            )
            ProfileSelectDialogField(
                label = stringResource(R.string.sub_setting_pre_profile),
                placeholder = stringResource(R.string.sub_setting_pre_profile_tip),
                value = prevProfile,
                onClick = { showPrevProfileDialog = true },
                onClear = { prevProfile = "" },
                supportingText = stringResource(R.string.sub_setting_entry_proxy_tip)
            )
            ProfileSelectDialogField(
                label = stringResource(R.string.sub_setting_next_profile),
                placeholder = stringResource(R.string.sub_setting_pre_profile_tip),
                value = nextProfile,
                onClick = { showNextProfileDialog = true },
                onClear = { nextProfile = "" },
                supportingText = stringResource(R.string.sub_setting_exit_proxy_tip)
            )
            NavigationBarsSpacer()
        }
    }

    if (showDeleteConfirm) {
        DeleteConfirmDialog(
            message = stringResource(R.string.confirm_delete_subscription_group),
            onConfirm = onDelete,
            onDismiss = { showDeleteConfirm = false }
        )
    }
    if (showPrevProfileDialog) {
        ServerSelectListDialog(
            title = stringResource(R.string.sub_setting_pre_profile),
            options = profileSuggestions,
            selectedOption = prevProfile,
            onSelected = {
                prevProfile = it
                showPrevProfileDialog = false
            },
            onDismiss = { showPrevProfileDialog = false }
        )
    }
    if (showNextProfileDialog) {
        ServerSelectListDialog(
            title = stringResource(R.string.sub_setting_next_profile),
            options = profileSuggestions,
            selectedOption = nextProfile,
            onSelected = {
                nextProfile = it
                showNextProfileDialog = false
            },
            onDismiss = { showNextProfileDialog = false }
        )
    }
}

@Composable
private fun ProfileSelectDialogField(
    label: String,
    placeholder: String,
    value: String,
    onClick: () -> Unit,
    onClear: () -> Unit,
    supportingText: String
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(
            modifier = Modifier
                .weight(1f)
                .clickable(role = Role.Button, onClick = onClick),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Text(label, style = MaterialTheme.typography.labelMedium)
            Text(
                text = value.ifEmpty { placeholder },
                style = MaterialTheme.typography.bodyLarge,
                color = MaterialTheme.colorScheme.primary
            )
            Text(
                text = supportingText,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        IconButton(onClick = onClear) {
            Icon(
                painterResource(R.drawable.ic_delete_24dp),
                contentDescription = "${stringResource(R.string.logcat_clear)}, $label"
            )
        }
    }
}
