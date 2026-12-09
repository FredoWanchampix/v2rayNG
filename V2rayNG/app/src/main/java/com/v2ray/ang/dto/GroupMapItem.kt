package com.v2ray.ang.dto

import com.v2ray.ang.dto.entities.SubscriptionUsageInfo

data class GroupMapItem(
    var id: String,
    var remarks: String,
    /** Информация о трафике/сроке подписки (панель отдаёт её в заголовках ответа). */
    val usageInfo: SubscriptionUsageInfo? = null,
)
