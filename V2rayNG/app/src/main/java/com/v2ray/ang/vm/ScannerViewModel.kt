package com.v2ray.ang.vm

import android.app.Application
import android.content.ContentResolver
import android.graphics.BitmapFactory
import android.net.Uri
import androidx.lifecycle.viewModelScope
import com.v2ray.ang.AppConfig
import com.v2ray.ang.R
import com.v2ray.ang.ui.mobile.ScannerUiState
import com.v2ray.ang.util.LogUtil
import com.v2ray.ang.util.QRCodeDecoder
import com.v2ray.ang.util.QrSegmentCodec
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

class ScannerViewModel(application: Application) : BaseViewModel(application) {

    sealed interface ScannerViewModelEvent : ViewModelEvent {
        data class ScanResult(val text: String) : ScannerViewModelEvent

        /** Сегмент серии принят, но нужен следующий файл: экран снова открывает выбор. */
        data object RequestNextFile : ScannerViewModelEvent
    }

    /** Сборщик сегментированного QR-экспорта (серия V2NGQR1). */
    private val segmentAssembler = QrSegmentCodec.Assembler()

    /** Последний обработанный текст: камера видит один QR много кадров подряд. */
    private var lastScanText: String? = null

    /** Отложенные действия на main-потоке (повторный выбор файла из колбэка). */
    private val mainHandler by lazy { android.os.Handler(android.os.Looper.getMainLooper()) }

    private val _scanState = MutableStateFlow(ScannerUiState.IDLE)
    val scanState: StateFlow<ScannerUiState> = _scanState.asStateFlow()

    /**
     * Обрабатывает распознанный текст. true - сканирование завершено (полная
     * ссылка получена), false - это сегмент серии, нужен следующий QR.
     * Сегменты принимаются в любом порядке; чужая серия сбрасывает накопленное.
     */
    private fun handleScan(text: String): Boolean {
        if (text == lastScanText) {
            // Дубликат того же QR (выбран тот же файл): молчание запрещено.
            val (got, total) = segmentAssembler.progress()
            if (total > 0 && got < total) {
                toast(getString(R.string.qr_scan_progress, got, total))
            }
            return false
        }
        lastScanText = text
        if (!QrSegmentCodec.isSegment(text)) {
            LogUtil.i(TAG_SCAN, "полная ссылка (не сегмент): ${text.take(40)}...")
            _viewModelEvent.trySend(ScannerViewModelEvent.ScanResult(text))
            return true
        }
        val payload = segmentAssembler.offer(text)
        if (payload != null) {
            LogUtil.i(TAG_SCAN, "серия собрана: ${payload.length} символов")
            _viewModelEvent.trySend(ScannerViewModelEvent.ScanResult(payload))
            return true
        }
        val (got, total) = segmentAssembler.progress()
        if (total > 0 && got >= total) {
            // Все сегменты на месте, но CRC не сошлась: просим повторить серию.
            LogUtil.w(TAG_SCAN, "CRC серии не сошлась ($got/$total), сброс накопителя")
            segmentAssembler.reset()
            lastScanText = null
            toast(R.string.qr_scan_crc_failed)
            return false
        }
        LogUtil.i(TAG_SCAN, "сегмент принят: $got из $total")
        toast(getString(R.string.qr_scan_progress, got, total))
        return false
    }

    companion object {
        private const val TAG_SCAN = "QrSegmentScan"
    }

    fun startScan() {
        _scanState.value = ScannerUiState.ACTIVE
    }

    fun stopScan() {
        _scanState.value = ScannerUiState.IDLE
    }

    fun decodeQrCodeFromUri(uri: Uri, contentResolver: ContentResolver) {
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val inputStream = contentResolver.openInputStream(uri)
                val bitmap = BitmapFactory.decodeStream(inputStream)
                inputStream?.close()
                val text = QRCodeDecoder.syncDecodeQRCode(bitmap)
                if (text.isNullOrEmpty()) {
                    LogUtil.w(TAG_SCAN, "файл: QR не распознан")
                    toast(R.string.toast_decoding_failed)
                } else {
                    // Сегмент серии (false): нужен следующий файл. Повторный
                    // chooser изнутри колбэка androidx может проигнорировать,
                    // поэтому откладываем запрос на следующий цикл main-потока.
                    if (!handleScan(text)) {
                        mainHandler.post {
                            _viewModelEvent.trySend(ScannerViewModelEvent.RequestNextFile)
                        }
                    }
                }
            } catch (e: Exception) {
                LogUtil.e(AppConfig.TAG, "Failed to decode QR code from file", e)
                toast(R.string.toast_decoding_failed)
            }
        }
    }
}
