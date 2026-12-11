package com.vegsh.vpn.data

import com.vegsh.vpn.R

/**
 * 全局主题。
 *
 * 主题只改「调色板」，不改布局：所有布局里的颜色都写成 `?attr/c_xxx`，
 * 因此切换主题时只要给 Activity 换一个 theme 再重建，全部页面同时变色，
 * 不需要逐页改颜色，也不会漏掉某个页面。
 *
 * @param styleRes 对应的 style（定义在 res/values/themes.xml）
 */
enum class AppTheme(val title: String, val subtitle: String, val styleRes: Int) {
    GREEN(
        "原版绿色",
        "深蓝底 + 绿色强调色",
        R.style.Theme_Vegsh
    ),
    GRAY(
        "灰黑",
        "中性灰黑底，接近 FlClash 配色",
        R.style.Theme_Vegsh_Gray
    )
}
