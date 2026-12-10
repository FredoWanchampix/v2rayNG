package com.v2ray.ang.dto

import java.io.Serializable

/** One persisted delay-test result delivered from the task process to the UI. */
data class RealPingResult(
    val guid: String,
    val delayMillis: Long,
    /** Скорость скачивания, Б/с: заполнено только у пробы скорости. */
    val speedBytesPerSec: Long = 0L,
    /** Проба скорости скачала весь тестовый файл. */
    val stable: Boolean = false,
    /** true - это результат пробы СКОРОСТИ, а не задержки. */
    val isSpeed: Boolean = false,
) : Serializable
