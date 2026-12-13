package com.vegsh.vpn.data

/**
 * 智能分流的「国内域名后缀表」。
 *
 * 用途只有一个：本地 DNS 代理在处理一条查询时，判断该域名应该问国内 DNS 还是国外 DNS。
 * 判断方式是后缀匹配（与 Clash 的 DOMAIN-SUFFIX 语义一致）：
 * 域名逐级去掉最前面的标签，只要某一级命中本表里的后缀，就判为国内域名。
 * 例：`upos-sz-mirrorali.bilivideo.com` -> `bilivideo.com` 命中 -> 国内。
 *
 * 为什么需要这张表：
 * 只按 IP 分流时，DNS 解析这一步是失控的。国内 DNS 对 google/youtube/chatgpt 这类域名
 * 返回的不是超时，而是**一个假的 A 记录**（污染 IP），系统看到有结果就不会去问下一个 DNS。
 * 那个假 IP 不在国内网段里，于是被路由判成「国外」送进隧道，最后连到假服务器超时。
 * 实测对照（本机直查）：
 *   www.google.com  -> 223.5.5.5 返回 185.45.5.35（假）
 *   www.baidu.com   -> 223.5.5.5 返回 183.2.172.177（真）
 *   github.com      -> 223.5.5.5 返回 20.247.166.64（真，GitHub 只封 IP 不污染）
 * 这就解释了「GitHub 能连、Google 连不上」这个现象。
 *
 * 有了这张表，DNS 这一层就按域名分开了：
 *   国内域名 -> 问 223.5.5.5 等国内 DNS，拿到最近的国内 CDN 地址，走本机出口；
 *   其它域名 -> 直接问 1.1.1.1 / 8.8.8.8，查询本身走隧道，拿到真实地址，走节点。
 *
 * 条数 216 条，纯字符串常量，不超过 JVM 单字符串上限。
 */
object CnDomainSuffixes {
    const val COUNT = 216

    private val CHUNK = """
        "cn",
        "com.cn",
        "net.cn",
        "org.cn",
        "gov.cn",
        "edu.cn",
        "ac.cn",
        "中国",
        "公司",
        "网络",
        "baidu.com",
        "bdstatic.com",
        "bdimg.com",
        "bcebos.com",
        "bcevod.com",
        "qq.com",
        "gtimg.com",
        "qpic.cn",
        "qlogo.cn",
        "tencent.com",
        "tencentcloudapi.com",
        "myqcloud.com",
        "qcloud.com",
        "tencent-cloud.net",
        "weixin.qq.com",
        "wechat.com",
        "weixin.com",
        "wx.qq.com",
        "alipay.com",
        "alibaba.com",
        "aliyun.com",
        "alicdn.com",
        "aliyuncs.com",
        "aliapp.org",
        "alikunlun.com",
        "aliimg.com",
        "alibabausercontent.com",
        "taobao.com",
        "tmall.com",
        "tbcdn.cn",
        "taobaocdn.com",
        "alicdn.net",
        "dingtalk.com",
        "aliwork.com",
        "yuque.com",
        "jd.com",
        "jd.hk",
        "360buyimg.com",
        "3.cn",
        "jcloud.com",
        "jdcloud.com",
        "bilibili.com",
        "bilivideo.com",
        "biliapi.net",
        "hdslb.com",
        "biligame.com",
        "douyin.com",
        "bytedance.com",
        "bytecdn.cn",
        "byteimg.com",
        "ixigua.com",
        "toutiao.com",
        "snssdk.com",
        "pstatp.com",
        "feishu.cn",
        "larksuite.com",
        "xiaohongshu.com",
        "xhscdn.com",
        "xhsimg.com",
        "weibo.com",
        "weibo.cn",
        "sina.com.cn",
        "sinaimg.cn",
        "sinajs.cn",
        "weibo.cc",
        "sohu.com",
        "sohucs.com",
        "ifeng.com",
        "phoenix.cn",
        "163.com",
        "126.net",
        "127.net",
        "netease.com",
        "yeah.net",
        "126.com",
        "netease.im",
        "qihoo.com",
        "360.cn",
        "qhimg.com",
        "qhmsg.com",
        "so.com",
        "xiaomi.com",
        "mi.com",
        "miui.com",
        "xiaomi.net",
        "mifile.cn",
        "huawei.com",
        "hicloud.com",
        "dbankcdn.com",
        "vmall.com",
        "honor.com",
        "oppo.com",
        "heytapmobi.com",
        "vivo.com",
        "iqoo.com",
        "zhihu.com",
        "zhimg.com",
        "douban.com",
        "doubanio.com",
        "kuaishou.com",
        "kwimgs.com",
        "gifshow.com",
        "chenzhongtech.com",
        "pinduoduo.com",
        "pddpic.com",
        "yangkeduo.com",
        "meituan.com",
        "dianping.com",
        "meituan.net",
        "sankuai.com",
        "ele.me",
        "eleme.cn",
        "elemecdn.com",
        "ctrip.com",
        "trip.com",
        "qunar.com",
        "ly.com",
        "elong.com",
        "didiglobal.com",
        "xiaojukeji.com",
        "didi.cn",
        "12306.cn",
        "12306.com",
        "rail.com",
        "iqiyi.com",
        "iqiyipic.com",
        "qiyi.com",
        "youku.com",
        "youku.com.cn",
        "mgtv.com",
        "hitv.com",
        "le.com",
        "letv.com",
        "wasu.cn",
        "zhihu.com.cn",
        "csdn.net",
        "csdnimg.cn",
        "cnblogs.com",
        "oschina.net",
        "gitee.com",
        "gitee.io",
        "coding.net",
        "iflytek.com",
        "xfyun.cn",
        "wps.cn",
        "wps.com",
        "kdocs.cn",
        "kingsoft.com",
        "ksosoft.com",
        "unionpay.com",
        "95516.com",
        "chinaums.com",
        "icbc.com.cn",
        "ccb.com",
        "abchina.com",
        "boc.cn",
        "cmbchina.com",
        "pingan.com",
        "pa18.com",
        "cgbchina.com.cn",
        "cainiao.com",
        "yunjiweidian.com",
        "pplive.com",
        "pptvyun.com",
        "chinanetcenter.com",
        "wscdns.com",
        "99cdn.com",
        "wscloudcdn.com",
        "lxdns.com",
        "ourdvss.com",
        "bcs.duapp.com",
        "duapp.com",
        "chinaunicom.com.cn",
        "chinaunicom.com",
        "10010.com",
        "chinatelecom.com.cn",
        "189.cn",
        "ct10000.com",
        "chinamobile.com",
        "10086.cn",
        "teddymobile.cn",
        "cnnic.cn",
        "cnnic.net.cn",
        "dns.cn",
        "sina.com",
        "wangzhanwang.com",
        "zol.com.cn",
        "pconline.com.cn",
        "autohome.com.cn",
        "people.com.cn",
        "xinhuanet.com",
        "news.cn",
        "cctv.com",
        "cctv.cn",
        "cntv.cn",
        "thepaper.cn",
        "jiemian.com",
        "mps.gov.cn",
        "chinatax.gov.cn",
        "si.gov.cn",
        "tsinghua.edu.cn",
        "pku.edu.cn",
        "zju.edu.cn",
        "fudan.edu.cn",
        "com.hk",
        "com.tw",
    """

    @Volatile
    private var cached: Array<String>? = null

    /** 后缀数组（惰性 split 一次，之后复用）。全部小写、不带前导点。 */
    fun all(): Array<String> {
        cached?.let { return it }
        synchronized(this) {
            cached?.let { return it }
            val arr = CHUNK.split('\n')
                .map { it.trim().trim(',').trim('"').trim() }
                .filter { it.isNotEmpty() }
                .toTypedArray()
            cached = arr
            return arr
        }
    }

    /**
     * 是否国内域名（后缀匹配）。
     *
     * 从最长后缀开始比：把 host 逐级截短，每级都与表比对。
     * 表里同时有 `cn` 和 `com.cn`，`www.sina.com.cn` 会先命中 `com.cn`，
     * 结果一致，所以顺序不影响正确性。
     */
    fun isCnDomain(host: String): Boolean {
        val h = host.trim().trimEnd('.').lowercase()
        if (h.isEmpty()) return false
        // 纯 IP 直接判否，交给 IP 分流逻辑
        if (h[0].isDigit() || h.contains(':')) return false
        val set = suffixSet()
        var cur = h
        while (true) {
            if (cur in set) return true
            val dot = cur.indexOf('.')
            if (dot < 0) return false
            cur = cur.substring(dot + 1)
        }
    }

    /**
     * 后缀集合（用于 O(1) 命中）。
     *
     * isCnDomain 在每条 DNS 查询上都会被调用，逐条遍历 216 个后缀 × 最多 6~7 级
     * 是一笔可以省掉的开销；转成 HashSet 之后每级只剩一次哈希查找。
     */
    @Volatile
    private var suffixSetCache: HashSet<String>? = null
    private fun suffixSet(): HashSet<String> {
        suffixSetCache?.let { return it }
        synchronized(this) {
            suffixSetCache?.let { return it }
            val s = HashSet<String>(all().size * 2)
            for (x in all()) s.add(x)
            suffixSetCache = s
            return s
        }
    }
}
