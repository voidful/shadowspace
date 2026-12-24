import Foundation

/// 把 App 狀態轉成 sing-box 設定檔（JSON）。
/// 目標格式為 sing-box 1.12+：
/// - DNS 使用新版 typed servers
/// - 路由規則使用 rule action 與 clash_mode，模式切換走 Clash API 不需重啟
enum SingBoxConfigBuilder {

    struct BuildResult {
        var json: [String: Any]
        /// 節點 ID → 設定檔中的 outbound tag（切換節點時用）
        var tagByNodeID: [UUID: String]
        /// 群組 ID → outbound tag
        var tagByGroupID: [UUID: String] = [:]
    }

    static let selectorTag = "PROXY"
    static let autoTag = "AUTO"
    static let directTag = "DIRECT"
    /// TUN 介面的位址，以及同網段內由 sing-box 攔截並回答 DNS 的位址（sing-box 預設取介面位址的下一個）。
    /// 刻意不用私有網段：所在區網若剛好涵蓋這個位址，流量會送往區網而不是 TUN。
    /// 198.18.0.0/15 保留給網路測試、區網不會用；避開 198.18.x 是因為 Clash 系列預設用它。
    static let tunAddress = "198.19.0.1"
    static let tunDNS = "198.19.0.2"
    static let tailscaleTag = "TAILSCALE"
    static let xrayEgressTag = "xray-egress"

    private static let ruleSetBaseURL: [String: String] = [
        "geosite": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set",
        "geoip": "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set",
    ]

    static func build(nodes: [ProxyNode],
                      selectedID: UUID?,
                      settings: AppSettings,
                      mode: ProxyMode,
                      groups: [ProxyGroup] = [],
                      rules userRules: [UserRule] = [],
                      xray: XrayBridge? = nil,
                      tunStack: String = "mixed") -> BuildResult {

        // --- 唯一化 outbound tag ---
        var usedTags: Set<String> = [selectorTag, autoTag, directTag, tailscaleTag]
        var tagByNodeID: [UUID: String] = [:]
        for node in nodes {
            tagByNodeID[node.id] = uniqueTag(node.name, fallback: "\(node.server):\(node.port)", used: &usedTags)
        }

        let nodeTags = nodes.compactMap { tagByNodeID[$0.id] }

        // --- 群組 tag（避免與節點 / 保留字衝突）---
        var tagByGroupID: [UUID: String] = [:]
        for group in groups {
            tagByGroupID[group.id] = uniqueTag(group.name, fallback: "群組", used: &usedTags)
        }
        // 只保留至少有一個有效成員的群組
        let validGroups = groups.filter { group in
            group.memberNodeIDs.contains { tagByNodeID[$0] != nil }
        }
        let groupTags = validGroups.compactMap { tagByGroupID[$0.id] }

        let defaultTag = selectedID.flatMap { tagByGroupID[$0] ?? tagByNodeID[$0] }
            ?? groupTags.first ?? nodeTags.first ?? directTag

        // --- outbounds ---
        var outbounds: [[String: Any]] = []
        var selectorMembers: [String] = groupTags     // 群組排在最前面
        if nodes.count > 1 {
            selectorMembers.append(autoTag)
        }
        selectorMembers.append(contentsOf: nodeTags)

        outbounds.append([
            "type": "selector",
            "tag": selectorTag,
            "outbounds": selectorMembers,
            "default": defaultTag,
            "interrupt_exist_connections": true,
        ])
        if nodes.count > 1 {
            outbounds.append(urlTestOutbound(
                tag: autoTag, members: nodeTags, settings: settings))
        }
        // 使用者自訂群組
        for group in validGroups {
            let memberTags = group.memberNodeIDs.compactMap { tagByNodeID[$0] }
            guard !memberTags.isEmpty else { continue }   // 保護 .select 的 first! 與 .urltest 空成員
            let gtag = tagByGroupID[group.id]!
            switch group.type {
            case .select:
                outbounds.append([
                    "type": "selector",
                    "tag": gtag,
                    "outbounds": memberTags,
                    "default": memberTags.first!,
                    "interrupt_exist_connections": true,
                ])
            case .urltest:
                outbounds.append(urlTestOutbound(
                    tag: gtag, members: memberTags, settings: settings))
            }
        }
        var endpoints: [[String: Any]] = []
        for node in nodes {
            if let port = xray?.ports[node.id], let xray {
                // 協議交給 Xray，這裡只看到一個本機 SOCKS；節點鏈在 Xray 的出口端套用
                outbounds.append([
                    "type": "socks", "tag": tagByNodeID[node.id]!, "version": "5",
                    "server": "127.0.0.1", "server_port": port,
                    "username": XrayBridge.user, "password": xray.password,
                ])
            } else if node.needsXray {
                outbounds.append(unavailableOutbound(tag: tagByNodeID[node.id]!))
            } else if node.proto == .wireguard {
                endpoints.append(wireguardEndpoint(for: node, tag: tagByNodeID[node.id]!))
            } else {
                let detour = node.dialerNodeID.flatMap { tagByNodeID[$0] }
                outbounds.append(outbound(for: node, tag: tagByNodeID[node.id]!, detour: detour,
                                          defaultFingerprint: settings.tlsFingerprint))
            }
        }
        if settings.tailscaleEnabled {
            endpoints.append(tailscaleEndpoint(settings: settings))
        }
        // 直連的網站每次都查新位址；沿用過期的結果只適合節點
        outbounds.append(["type": "direct", "tag": directTag,
                          "domain_resolver": ["server": "dns-direct", "disable_optimistic_cache": true]])

        // --- 路由規則 ---
        // 順序：sniff → (TUN: DNS 劫持) → 私有 IP 直連 → 廣告阻擋（所有模式）
        //      → 模式捷徑（Global/Direct）→ 自訂規則 → 中國大陸直連 → final
        var routeRules: [[String: Any]] = []
        if let xray {
            // Xray 的對外連線一律由 sing-box 撥號：有中轉的走中轉，其餘直連。必須排在最前面，否則會繞回代理形成迴圈。
            for node in nodes where xray.ports[node.id] != nil {
                guard let relay = node.dialerNodeID.flatMap({ tagByNodeID[$0] }) else { continue }
                routeRules.append(["inbound": [xrayEgressTag], "auth_user": [XrayBridge.egressUser(for: node)],
                                   "outbound": relay])
            }
            // 這裡連的是節點，位址要能沿用上次的結果（同 default_domain_resolver）
            routeRules.append(["inbound": [xrayEgressTag], "action": "resolve", "server": "dns-direct", "rewrite_ttl": 30])
            routeRules.append(["inbound": [xrayEgressTag], "outbound": directTag])
            if settings.tunMode, let path = xray.binaryPath {
                routeRules.append(["process_path": [path], "outbound": directTag])
            }
        }
        // 群組看全部成員，因為自動群組會自己換節點
        let chosenNodes = validGroups.first { tagByGroupID[$0.id] == defaultTag }
            .map { group in nodes.filter { group.memberNodeIDs.contains($0.id) } }
            ?? nodes.filter { tagByNodeID[$0.id] == defaultTag }
        if settings.tunMode, !chosenNodes.contains(where: \.runsOverUDP) {
            // 瀏覽器的 QUIC 包進 TCP 節點，遇到掉包會兩層互相拖慢；直接拒絕，瀏覽器會改用 TCP。
            // 要排在 sniff 之前，系統才會收到「連不到」的回覆而立刻改用；之後才拒絕只會讓它等到逾時。
            // 只看連線當下的選擇：之後改選 UDP 節點，網站照樣能用 TCP 開。
            routeRules.append([
                "type": "logical", "mode": "and",
                "rules": [["network": "udp", "port": 443], ["clash_mode": "Direct", "invert": true]],
                "action": "reject", "no_drop": true,
            ])
        }
        routeRules.append(["action": "sniff"])
        if settings.tunMode {
            routeRules.append(["protocol": "dns", "action": "hijack-dns"])
        }
        // Tailscale endpoint 會回報 MagicDNS 網域、peer 與已接受 subnet/exit-node 的 preferred routes。
        // 必須放在私有 IP 直連之前，否則 tailnet / subnet route 可能先被 DIRECT 吃掉。
        if settings.tailscaleEnabled {
            routeRules.append([
                "preferred_by": [tailscaleTag],
                "action": "route",
                "outbound": tailscaleTag,
            ])
        }
        routeRules.append(["ip_is_private": true, "outbound": directTag])

        // 需要引用的 rule_set（tag → 定義）
        var ruleSets: [String: [String: Any]] = [:]
        func ensureRuleSet(_ tag: String) {
            guard ruleSets[tag] == nil else { return }
            let repo = tag.hasPrefix("geoip-") ? "geoip" : "geosite"
            ruleSets[tag] = remoteRuleSet(tag: tag, url: "\(ruleSetBaseURL[repo]!)/\(tag).srs",
                                          format: "binary", interval: "3d")
        }

        if settings.adBlock {
            ensureRuleSet("geosite-category-ads-all")
            routeRules.append(["rule_set": ["geosite-category-ads-all"], "action": "reject"])
        }

        routeRules.append(["clash_mode": "Global", "outbound": selectorTag])
        // 理由同下方的 DNS 規則
        routeRules.append(["clash_mode": "Direct", "action": "resolve", "server": "dns-bootstrap",
                           "disable_optimistic_cache": true, "rewrite_ttl": 1])
        routeRules.append(["clash_mode": "Direct", "outbound": directTag])

        var urlRuleSetIndex = 0
        for rule in userRules where rule.enabled && !rule.values.isEmpty {
            if rule.type == .ruleSet {
                // 使用者訂閱的遠端規則集（.srs binary 或 .json source）
                var tags: [String] = []
                for url in rule.values {
                    let tag = "ruleset-\(urlRuleSetIndex)"
                    urlRuleSetIndex += 1
                    let format = url.lowercased().hasSuffix(".srs") ? "binary" : "source"
                    ruleSets[tag] = remoteRuleSet(tag: tag, url: url, format: format, interval: "1d")
                    tags.append(tag)
                }
                var d: [String: Any] = ["rule_set": tags]
                switch rule.policy {
                case .reject: d["action"] = "reject"
                case .proxy: d["outbound"] = selectorTag
                case .direct: d["outbound"] = directTag
                }
                routeRules.append(d)
            } else if let dict = ruleDict(rule, ensureRuleSet: ensureRuleSet) {
                routeRules.append(dict)
            }
        }

        if settings.chinaDirect {
            ensureRuleSet("geosite-cn")
            ensureRuleSet("geoip-cn")
            routeRules.append(["rule_set": ["geosite-cn"], "outbound": directTag])
            routeRules.append(["rule_set": ["geoip-cn"], "outbound": directTag])
        }

        var route: [String: Any] = [
            "rules": routeRules,
            "final": selectorTag,
            // 節點網域的查詢結果只信 30 秒：旅館登入頁回過的假位址、家用線路換過的 IP 都能很快更新
            // （過期時先沿用舊位址、背景重查，見下方 optimistic，不會讓連線等待）
            "default_domain_resolver": ["server": "dns-direct", "rewrite_ttl": 30],
        ]
        if !ruleSets.isEmpty {
            route["rule_set"] = ruleSets.keys.sorted().map { ruleSets[$0]! }
        }
        if settings.tunMode {
            route["auto_detect_interface"] = true
        }

        // --- DNS ---
        var dnsRules: [[String: Any]] = []
        if settings.tailscaleEnabled && settings.tailscaleMagicDNS {
            // 只有 tailnet 自己的網域交給 MagicDNS，其餘走後續規則
            dnsRules.append([
                "preferred_by": [tailscaleTag],
                "action": "route",
                "server": "dns-tailscale",
            ])
        }
        // 只有節點網域可以先用過期的位址；一般查詢停用，免得網站換了位址還先拿到舊的
        func lookup(_ match: [String: Any], server: String) -> [String: Any] {
            match.merging(["server": server, "disable_optimistic_cache": true]) { $1 }
        }
        // 直連等於沒開 VPN，要用當地網路自己的 DNS：旅館 Wi-Fi 的登入頁常常只有它查得到。
        // TTL 設成 1 秒，登入前的答案才不會留到登入後。
        dnsRules.append(lookup(["clash_mode": "Direct", "rewrite_ttl": 1], server: "dns-bootstrap"))
        dnsRules.append(lookup(["clash_mode": "Global"], server: "dns-remote"))
        if settings.adBlock {
            dnsRules.append(["rule_set": "geosite-category-ads-all", "action": "reject"])
        }
        if settings.chinaDirect {
            dnsRules.append(lookup(["rule_set": "geosite-cn"], server: "dns-direct"))
        }
        // 核心只認得規則裡出現過的模式；少了這條，從全域或直連切到「規則」會沒有作用
        dnsRules.append(lookup(["clash_mode": "Rule"], server: "dns-remote"))
        var dnsServers: [[String: Any]] = [
            // 加密 DNS 使用網域時先靠系統 resolver 找到 DNS 主機，避免 dns-direct 自我解析循環。
            ["type": "local", "tag": "dns-bootstrap"],
            dnsServerDict(tag: "dns-direct", spec: settings.localDNS, detour: nil,
                          domainResolver: "dns-bootstrap"),
            dnsServerDict(tag: "dns-remote", spec: settings.remoteDNS, detour: selectorTag,
                          domainResolver: "dns-bootstrap"),
        ]
        if settings.tailscaleEnabled && settings.tailscaleMagicDNS {
            dnsServers.append([
                "type": "tailscale",
                "tag": "dns-tailscale",
                "endpoint": tailscaleTag,
                "accept_default_resolvers": false,
            ])
        }
        let dns: [String: Any] = [
            "servers": dnsServers,
            "rules": dnsRules,
            "final": "dns-remote",
            "strategy": "prefer_ipv4",
            // UDP 查詢掉了不會重送，預設要等 10 秒
            "timeout": "5s",
            // 當地 DNS 掉包或被擋時，沿用上次查到的節點位址，不讓所有連線一起卡住
            "optimistic": ["enabled": true, "timeout": "7d"],
        ]

        // --- inbounds ---
        let listenAddr = settings.allowLAN ? "0.0.0.0" : "127.0.0.1"
        var inbounds: [[String: Any]] = []
        if settings.tunMode {
            inbounds.append([
                "type": "tun",
                "tag": "tun-in",
                "address": ["\(tunAddress)/30", "fdfe:dcba:9876::1/126"],
                "auto_route": true,
                "strict_route": false,
                "stack": tunStack,
            ])
        }
        inbounds.append([
            "type": "mixed",
            "tag": "mixed-in",
            "listen": listenAddr,
            "listen_port": settings.mixedPort,
        ])
        if let xray {
            let users = Set(nodes.filter { xray.ports[$0.id] != nil }.map(XrayBridge.egressUser)).sorted()
            inbounds.append([
                "type": "socks",
                "tag": xrayEgressTag,
                "listen": "127.0.0.1",
                "listen_port": xray.egressPort,
                "users": users.map { ["username": $0, "password": xray.password] },
            ])
        }

        var config: [String: Any] = [
            "log": ["level": "info", "timestamp": true],
            "dns": dns,
            "inbounds": inbounds,
            "outbounds": outbounds,
            "route": route,
            "experimental": [
                "clash_api": [
                    "external_controller": "127.0.0.1:\(settings.apiPort)",
                    "secret": settings.apiSecret,
                    "default_mode": mode.clashMode,
                ],
                "cache_file": ["enabled": true, "store_dns": true],
            ],
        ]
        if !endpoints.isEmpty {
            config["endpoints"] = endpoints
        }
        return BuildResult(json: config, tagByNodeID: tagByNodeID, tagByGroupID: tagByGroupID)
    }

    /// 遠端規則集：經代理更新（下載來源 GitHub 在中國大陸常連不上），啟動時先用本機起始檔。
    private static func remoteRuleSet(tag: String, url: String, format: String, interval: String) -> [String: Any] {
        ["type": "remote", "tag": tag, "format": format, "url": url,
         "initial_path": RuleSetSeed.path(tag: tag, format: format),
         "http_client": ["detour": selectorTag], "update_interval": interval]
    }

    static func jsonData(_ config: [String: Any]) throws -> Data {
        try JSONSerialization.data(withJSONObject: config, options: [.prettyPrinted, .sortedKeys])
    }

    /// 產生不與 used 衝突的唯一 tag（名稱空白時用 fallback），衝突時附加序號並登記到 used。
    private static func uniqueTag(_ rawName: String, fallback: String, used: inout Set<String>) -> String {
        var base = rawName.trimmingCharacters(in: .whitespacesAndNewlines)
        if base.isEmpty { base = fallback }
        var tag = base
        var n = 2
        while used.contains(tag) {
            tag = "\(base) \(n)"
            n += 1
        }
        used.insert(tag)
        return tag
    }

    // MARK: - 自訂規則 → 路由規則

    private static func ruleDict(_ rule: UserRule,
                                 ensureRuleSet: (String) -> Void) -> [String: Any]? {
        var dict: [String: Any] = [:]
        let values = rule.values
        switch rule.type {
        case .domainSuffix: dict["domain_suffix"] = values
        case .domainKeyword: dict["domain_keyword"] = values
        case .domainExact: dict["domain"] = values
        case .ipCIDR: dict["ip_cidr"] = values
        case .processName: dict["process_name"] = values
        case .geoIP:
            let tags = values.map { "geoip-\($0.lowercased())" }
            tags.forEach(ensureRuleSet)
            dict["rule_set"] = tags
        case .geosite:
            let tags = values.map { "geosite-\($0.lowercased())" }
            tags.forEach(ensureRuleSet)
            dict["rule_set"] = tags
        case .ruleSet:
            return nil   // 由 build() 直接處理（需要 URL）
        }
        switch rule.policy {
        case .reject: dict["action"] = "reject"
        case .proxy: dict["outbound"] = selectorTag
        case .direct: dict["outbound"] = directTag
        }
        return dict
    }

    // MARK: - DNS server 規格

    /// 常用加密 DNS 的固定位址。先用當地 DNS 查 DNS 主機的位址，在會竄改 DNS 的網路上會查到假的，
    /// 之後所有查詢都會失敗；所以直接連 IP，憑證仍照主機名稱驗證。
    private static let dnsHostAddresses = ["dns.google": "8.8.8.8", "cloudflare-dns.com": "1.1.1.1"]

    /// spec 支援："local"（系統解析）、IP（UDP）、https://（DoH）、h3://（DoH3）、tls://（DoT）
    static func dnsServerDict(tag: String, spec: String, detour: String?,
                              domainResolver: String? = nil) -> [String: Any] {
        var d: [String: Any] = ["tag": tag]
        let s = spec.trimmingCharacters(in: .whitespacesAndNewlines)
        if s == "local" || s.isEmpty {
            d["type"] = "local"
            return d
        }
        if (s.hasPrefix("https://") || s.hasPrefix("h3://")), let url = URL(string: s) {
            d["type"] = s.hasPrefix("h3://") ? "h3" : "https"
            d["server"] = url.host ?? s
            if !url.path.isEmpty, url.path != "/dns-query" {
                d["path"] = url.path
            }
        } else if s.hasPrefix("tls://") {
            d["type"] = "tls"
            d["server"] = String(s.dropFirst("tls://".count))
        } else {
            d["type"] = "udp"
            d["server"] = s
        }
        var tls: [String: Any] = [:]
        if let host = d["server"] as? String, let address = dnsHostAddresses[host.lowercased()] {
            d["server"] = address
            tls["server_name"] = host
        } else if let domainResolver, d["type"] as? String != "udp" {
            d["domain_resolver"] = domainResolver
        }
        if detour == nil, d["type"] as? String == "https" {
            // 直連用的中國公共 DNS（例如 223.5.5.5）收到後量子金鑰交換會直接斷線，只送傳統曲線
            tls["curve_preferences"] = ["X25519", "P256"]
        }
        if !tls.isEmpty { d["tls"] = tls.merging(["enabled": true]) { $1 } }
        if let detour { d["detour"] = detour }
        return d
    }

    // MARK: - Tailscale / URLTest

    static func tailscaleEndpoint(settings: AppSettings) -> [String: Any] {
        var endpoint: [String: Any] = [
            "type": "tailscale",
            "tag": tailscaleTag,
            "state_directory": "tailscale",
            "accept_routes": settings.tailscaleAcceptRoutes,
        ]
        let authKey = settings.tailscaleAuthKey.trimmingCharacters(in: .whitespacesAndNewlines)
        let controlURL = settings.tailscaleControlURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let hostname = settings.tailscaleHostname.trimmingCharacters(in: .whitespacesAndNewlines)
        let exitNode = settings.tailscaleExitNode.trimmingCharacters(in: .whitespacesAndNewlines)
        if !authKey.isEmpty { endpoint["auth_key"] = authKey }
        if !controlURL.isEmpty { endpoint["control_url"] = controlURL }
        if !hostname.isEmpty { endpoint["hostname"] = hostname }
        if !exitNode.isEmpty {
            endpoint["exit_node"] = exitNode
            endpoint["exit_node_allow_lan_access"] = settings.tailscaleExitNodeAllowLAN
        }
        return endpoint
    }

    static func urlTestOutbound(tag: String, members: [String], settings: AppSettings) -> [String: Any] {
        return [
            "type": "urltest",
            "tag": tag,
            "outbounds": members,
            "url": settings.effectiveLatencyTestURL,
            "interval": "\(max(1, settings.latencyTestIntervalMinutes))m",
            "tolerance": max(0, settings.latencyTestToleranceMS),
            "idle_timeout": "30m",
            "interrupt_exist_connections": false,
        ]
    }

    // MARK: - 單一節點 → outbound

    /// WireGuard 在 sing-box 1.11+ 是 endpoint（非 outbound）。
    static func wireguardEndpoint(for node: ProxyNode, tag: String) -> [String: Any] {
        var peer: [String: Any] = [
            "address": node.server,
            "port": node.port,
            "public_key": node.wgPeerPublicKey ?? "",
            "allowed_ips": ["0.0.0.0/0", "::/0"],
            "persistent_keepalive_interval": 25,
        ]
        if let psk = node.wgPresharedKey, !psk.isEmpty {
            peer["pre_shared_key"] = psk
        }
        if let reserved = node.wgReserved { peer["reserved"] = reserved }
        var endpoint: [String: Any] = [
            "type": "wireguard",
            "tag": tag,
            "address": node.wgLocalAddress ?? ["172.16.0.2/32"],
            "private_key": node.wgPrivateKey ?? "",
            "peers": [peer],
        ]
        if let mtu = node.wgMTU { endpoint["mtu"] = mtu }
        return endpoint
    }

    /// 需要 Xray 但核心沒有啟動的節點：保留在清單裡，但一定連不上。
    /// 不能退回直連或拿掉專屬參數硬連，那會外洩流量或少做驗證。
    private static func unavailableOutbound(tag: String) -> [String: Any] {
        ["type": "socks", "tag": tag, "version": "5", "server": "127.0.0.1", "server_port": 1]
    }

    /// sing-box 檢查設定失敗時，只說得出是「第幾個 outbound」。如果那是節點，就換成連不上的代替品，
    /// 並回傳它的 tag 與錯誤原因；不是節點造成的錯誤回傳 nil。
    static func disableNode(blamedBy error: String, in config: inout [String: Any],
                            nodeTags: Set<String>) -> (tag: String, reason: String)? {
        guard let match = error.firstMatch(of: #/(outbound|endpoint)s?\[(\d+)\][.:]?\s*(.*)/#), let index = Int(match.2)
        else { return nil }
        let section = "\(match.1)s"
        guard let entries = config[section] as? [[String: Any]], entries.indices.contains(index),
              let tag = entries[index]["tag"] as? String, nodeTags.contains(tag) else { return nil }
        disable(index, of: section, tag: tag, in: &config)
        return (tag, String(match.3))
    }

    private static func disable(_ index: Int, of section: String, tag: String, in config: inout [String: Any]) {
        var entries = config[section] as? [[String: Any]] ?? []
        if section == "outbounds" {
            entries[index] = unavailableOutbound(tag: tag)
            config[section] = entries
        } else {
            entries.remove(at: index)
            config[section] = entries.isEmpty ? nil : entries
            config["outbounds"] = (config["outbounds"] as? [[String: Any]] ?? []) + [unavailableOutbound(tag: tag)]
        }
    }

    /// 停用金鑰長度不是 32 位元組的 WireGuard 節點，回傳「節點 tag → 原因」。
    static func disableBrokenWireGuard(in config: inout [String: Any], nodeTags: Set<String>) -> [String: String] {
        var rejected: [String: String] = [:]
        for (index, endpoint) in (config["endpoints"] as? [[String: Any]] ?? []).enumerated().reversed() {
            guard endpoint["type"] as? String == "wireguard",
                  let tag = endpoint["tag"] as? String, nodeTags.contains(tag) else { continue }
            let peers = endpoint["peers"] as? [[String: Any]] ?? []
            let keys = [endpoint["private_key"]] + peers.flatMap { [$0["public_key"], $0["pre_shared_key"]] }
            let isBroken = keys.compactMap { $0 as? String }.contains { Data(base64Encoded: $0)?.count != 32 }
            guard isBroken else { continue }
            disable(index, of: "endpoints", tag: tag, in: &config)
            rejected[tag] = "WireGuard 金鑰格式不正確"
        }
        return rejected
    }

    static func outbound(for node: ProxyNode, tag: String, detour: String? = nil,
                         defaultFingerprint: String? = nil) -> [String: Any] {
        var ob: [String: Any] = [
            "tag": tag,
            "server": node.server,
            "server_port": node.port,
        ]
        switch node.proto {
        case .wireguard, .masque:
            return unavailableOutbound(tag: tag)   // 不會到這：WG 走 endpoint、MASQUE 走 Xray，已在 build() 分流
        case .shadowsocks:
            ob["type"] = "shadowsocks"
            ob["method"] = node.method ?? "aes-256-gcm"
            ob["password"] = node.password ?? ""
        case .vmess:
            ob["type"] = "vmess"
            ob["uuid"] = node.uuid ?? ""
            // sing-box 的 auto 遇到 TLS 會改成不加密的 zero，新版 Xray 伺服器已拒絕；Mac 都有 AES 硬體加速，直接指定
            let cipher = node.security ?? "auto"
            ob["security"] = cipher == "auto" ? "aes-128-gcm" : cipher
            ob["alter_id"] = node.alterId ?? 0
        case .vless:
            ob["type"] = "vless"
            ob["uuid"] = node.uuid ?? ""
            if let flow = node.flow { ob["flow"] = flow }
        case .trojan:
            ob["type"] = "trojan"
            ob["password"] = node.password ?? ""
        case .hysteria2:
            ob["type"] = "hysteria2"
            ob["password"] = node.password ?? ""
            if let type = node.obfs {
                var obfs: [String: Any] = ["type": type, "password": node.obfsPassword ?? ""]
                let size = (node.obfsPacketSize ?? "").split(separator: "-").compactMap { Int($0) }
                if size.count == 2 {
                    obfs["min_packet_size"] = size[0]
                    obfs["max_packet_size"] = size[1]
                }
                ob["obfs"] = obfs
            }
            let hops = hopRanges(node.hopPorts)
            if !hops.isEmpty {
                ob["server_ports"] = hops
                ob["hop_interval"] = "10s"
            }
        case .tuic:
            ob["type"] = "tuic"
            ob["uuid"] = node.uuid ?? ""
            ob["password"] = node.password ?? ""
            if let cc = node.congestionControl { ob["congestion_control"] = cc }
            if let relay = node.udpRelayMode { ob["udp_relay_mode"] = relay }
        case .anytls:
            ob["type"] = "anytls"
            ob["password"] = node.password ?? ""
        case .socks:
            ob["type"] = "socks"
            ob["version"] = "5"
            if let user = node.username { ob["username"] = user }
            if let pw = node.password { ob["password"] = pw }
        }

        if node.tls || node.proto == .anytls {
            var tls: [String: Any] = [
                "enabled": true,
                "server_name": node.sni ?? node.wsHost ?? node.server,
            ]
            if let pem = node.tlsCertificate { tls["certificate"] = pem }
            if node.insecure { tls["insecure"] = true }
            if let alpn = node.alpn, !alpn.isEmpty { tls["alpn"] = alpn }
            // uTLS 指紋：節點自帶 fp 優先；否則對 TLS-over-TCP 協議套用預設瀏覽器指紋
            // （抗 JA3 指紋分類，且 REALITY 本就需要 uTLS）。QUIC 協議（hysteria2/tuic）不套用。
            let supportsUTLS: Bool
            switch node.proto {
            case .vless, .trojan, .vmess, .anytls: supportsUTLS = true
            default: supportsUTLS = false
            }
            let fallbackFP = (supportsUTLS && !(defaultFingerprint ?? "").isEmpty) ? defaultFingerprint : nil
            let isReality = node.realityPublicKey?.isEmpty == false
            if let fp = node.fingerprint ?? fallbackFP {
                tls["utls"] = ["enabled": true, "fingerprint": isReality ? TLSFingerprintOptions.forReality(fp) : fp]
            }
            if let pbk = node.realityPublicKey, !pbk.isEmpty {
                var reality: [String: Any] = ["enabled": true, "public_key": pbk]
                if let sid = node.realityShortID { reality["short_id"] = sid }
                tls["reality"] = reality
            }
            ob["tls"] = tls
        }

        if let transport = transportDict(for: node) {
            ob["transport"] = transport
        }
        if let detour {
            ob["detour"] = detour   // 節點鏈：經中轉節點
        } else if node.proto != .hysteria2 && node.proto != .tuic {
            // 閒置的 TCP 連線每 45 秒確認一次（與 Chrome 相同）：手機熱點較不會把它清掉，
            // 睡眠醒來後也能更快發現連線已經斷了。sing-box 預設要等 5 分鐘。
            ob["tcp_keep_alive"] = "45s"
            ob["tcp_keep_alive_interval"] = "15s"
        }
        return ob
    }

    /// "20000-30000,40000" → sing-box 的 ["20000:30000", "40000:40000"]
    private static func hopRanges(_ spec: String?) -> [String] {
        (spec ?? "").split(separator: ",").compactMap { part in
            let ends = part.split(separator: "-").compactMap { Int($0.trimmingCharacters(in: .whitespaces)) }
            guard let low = ends.first, let high = ends.last, ends.count <= 2,
                  low <= high, (1...65535).contains(low), high <= 65535 else { return nil }
            return "\(low):\(high)"
        }
    }

    private static func transportDict(for node: ProxyNode) -> [String: Any]? {
        switch node.network {
        case "ws":
            var t: [String: Any] = ["type": "ws"]
            var path = node.wsPath ?? "/"
            // 處理 path 內嵌的 early data 參數（?ed=2048）
            if let range = path.range(of: "?ed=") {
                let edStr = path[range.upperBound...].prefix(while: \.isNumber)
                if let ed = Int(edStr) {
                    t["max_early_data"] = ed
                    t["early_data_header_name"] = "Sec-WebSocket-Protocol"
                }
                path = String(path[..<range.lowerBound])
            }
            t["path"] = path
            if let host = node.wsHost {
                t["headers"] = ["Host": host]
            }
            return t
        case "httpupgrade":
            // 「?ed=」是 Xray 客戶端自己的早期資料參數，不屬於真正的路徑
            let path = (node.wsPath ?? "/").components(separatedBy: "?ed=")[0]
            var t: [String: Any] = ["type": "httpupgrade", "path": path]
            if let host = node.wsHost { t["host"] = host }
            return t
        case "grpc":
            var t: [String: Any] = ["type": "grpc"]
            if let svc = node.grpcServiceName { t["service_name"] = svc }
            return t
        case "http":
            var t: [String: Any] = ["type": "http"]
            if let path = node.wsPath { t["path"] = path }
            if let host = node.wsHost { t["host"] = [host] }
            return t
        default:
            return nil
        }
    }
}
