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
                      xray: XrayBridge? = nil) -> BuildResult {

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
        outbounds.append(["type": "direct", "tag": directTag])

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
            routeRules.append(["inbound": [xrayEgressTag], "outbound": directTag])
            if settings.tunMode, let path = xray.binaryPath {
                routeRules.append(["process_path": [path], "outbound": directTag])
            }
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
            "default_domain_resolver": "dns-direct",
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
        dnsRules.append(contentsOf: [
            ["clash_mode": "Direct", "server": "dns-direct"],
            ["clash_mode": "Global", "server": "dns-remote"],
        ])
        if settings.adBlock {
            dnsRules.append(["rule_set": "geosite-category-ads-all", "action": "reject"])
        }
        if settings.chinaDirect {
            dnsRules.append(["rule_set": "geosite-cn", "server": "dns-direct"])
        }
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
        ]

        // --- inbounds ---
        let listenAddr = settings.allowLAN ? "0.0.0.0" : "127.0.0.1"
        var inbounds: [[String: Any]] = []
        if settings.tunMode {
            inbounds.append([
                "type": "tun",
                "tag": "tun-in",
                "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
                "auto_route": true,
                "strict_route": false,
                "stack": "mixed",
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
                "cache_file": ["enabled": true],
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
        if let detour { d["detour"] = detour }
        if let domainResolver, d["server"] != nil,
           d["type"] as? String != "udp" {
            d["domain_resolver"] = domainResolver
        }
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
        if let detour { ob["detour"] = detour }   // 節點鏈：經中轉節點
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
