import { type DragEvent, type MutableRefObject, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ArrowDown,
  ArrowUp,
  Check,
  ChevronDown,
  ChevronUp,
  FileText,
  KeyRound,
  Loader2,
  Network,
  Plus,
  RefreshCw,
  ShieldAlert,
  Trash2,
  Upload,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import type { NotifyVariant } from "@/components/ui/notify";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import type {
  DiscoveredLocalOVPN,
  OpenVPNConfig,
  OpenVPNProfile,
  OpenVPNRuntimeStatus,
  VPNRoutePolicy,
} from "@/types";

interface OpenVPNAPIResponse {
  ok: boolean;
  profile_id?: string;
  openvpn: OpenVPNConfig;
  openvpn_status: OpenVPNRuntimeStatus;
  discovered?: DiscoveredLocalOVPN[];
}

interface ProfileDraft {
  username: string;
  password: string;
  keyPassphrase: string;
  extraDomainsText: string;
  extraCIDRsText: string;
}

export interface OpenVPNViewProps {
  config?: OpenVPNConfig;
  runtimeStatus?: OpenVPNRuntimeStatus;
  privileged: boolean;
  isWindows: boolean;
  isIOS?: boolean;
  api: <T = unknown>(path: string, method?: string, body?: unknown) => Promise<T>;
  refreshStatus: () => Promise<void>;
  requestPrivilege: () => void;
  showMsg: (msg: string, variant?: NotifyVariant) => void;
  formatBytes: (bytes?: number) => string;
  importTriggerRef?: MutableRefObject<(() => void) | null>;
}

function splitCleanLines(raw: string): string[] {
  return raw
    .split(/[\r\n,;，；\s]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export function OpenVPNView({
  config,
  runtimeStatus,
  privileged,
  isWindows,
  isIOS = false,
  api,
  refreshStatus,
  requestPrivilege,
  showMsg,
  formatBytes,
  importTriggerRef,
}: OpenVPNViewProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [discovered, setDiscovered] = useState<DiscoveredLocalOVPN[]>([]);
  const [draggingFile, setDraggingFile] = useState(false);
  const [importing, setImporting] = useState(false);
  const [pasteMode, setPasteMode] = useState(false);
  const [pasteName, setPasteName] = useState("");
  const [pasteContent, setPasteContent] = useState("");
  const [busyProfileId, setBusyProfileId] = useState<string | null>(null);
  const [expandedRules, setExpandedRules] = useState<Record<string, boolean>>({});
  const [drafts, setDrafts] = useState<Record<string, ProfileDraft>>({});

  const profiles = useMemo(() => config?.profiles || [], [config?.profiles]);
  const activeProfileId = config?.active_profile_id || profiles[0]?.id || "";
  const ovpnEnabled = Boolean(config?.enabled && profiles.length > 0);

  const openFilePicker = useCallback(() => {
    fileInputRef.current?.click();
  }, []);

  useEffect(() => {
    if (importTriggerRef) {
      importTriggerRef.current = openFilePicker;
    }
    return () => {
      if (importTriggerRef) {
        importTriggerRef.current = null;
      }
    };
  }, [importTriggerRef, openFilePicker]);

  const loadDiscovered = useCallback(async () => {
    try {
      const res = await api<OpenVPNAPIResponse>("/api/openvpn", "GET");
      if (Array.isArray(res.discovered)) {
        setDiscovered(res.discovered);
      }
    } catch {
      // ignore background discovery errors
    }
  }, [api]);

  useEffect(() => {
    void loadDiscovered();
  }, [loadDiscovered]);

  useEffect(() => {
    setDrafts((prev) => {
      const next: Record<string, ProfileDraft> = {};
      for (const p of profiles) {
        const existing = prev[p.id];
        next[p.id] = {
          username: existing ? existing.username : p.username || "",
          password: existing ? existing.password : p.password || "",
          keyPassphrase: existing ? existing.keyPassphrase : p.key_passphrase || "",
          extraDomainsText: existing ? existing.extraDomainsText : (p.extra_domains || []).join("\n"),
          extraCIDRsText: existing ? existing.extraCIDRsText : (p.extra_cidrs || []).join("\n"),
        };
      }
      return next;
    });
  }, [profiles]);

  const unimportedDiscovered = useMemo(() => {
    return discovered.filter(
      (d) =>
        !profiles.some(
          (p) =>
            (d.server && p.server.toLowerCase() === d.server.toLowerCase() && (!d.port || p.port === d.port)) ||
            p.name.toLowerCase() === d.name.toLowerCase()
        )
    );
  }, [discovered, profiles]);

  const importRawOVPN = async (rawText: string, fileName?: string, explicitName?: string) => {
    const trimmed = rawText.trim();
    if (!trimmed) {
      showMsg("配置文件内容为空", "warning");
      return;
    }
    setImporting(true);
    try {
      const res = await api<OpenVPNAPIResponse>("/api/openvpn", "POST", {
        name: explicitName?.trim() || "",
        file_name: fileName || "",
        raw_ovpn: trimmed,
        auto_connect: privileged,
      });
      setPasteContent("");
      setPasteName("");
      setPasteMode(false);
      await refreshStatus();
      showMsg(
        res.openvpn?.enabled ? "已导入专网配置并启动连接" : "已导入专网配置文件",
        "success"
      );
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "导入专网配置失败", "destructive");
    } finally {
      setImporting(false);
    }
  };

  const handleImportLocalDiscovered = async (item: DiscoveredLocalOVPN) => {
    setImporting(true);
    try {
      const res = await api<OpenVPNAPIResponse>("/api/openvpn", "POST", {
        name: item.name,
        local_path: item.path,
        auto_connect: privileged,
      });
      await Promise.all([refreshStatus(), loadDiscovered()]);
      showMsg(
        res.openvpn?.enabled ? `已导入 ${item.name} 并启动连接` : `已导入 ${item.name}`,
        "success"
      );
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "导入本地配置失败", "destructive");
    } finally {
      setImporting(false);
    }
  };

  const handleFilesSelected = async (files: FileList | null) => {
    if (!files || files.length === 0) return;
    const file = files[0];
    if (file.size > 2 * 1024 * 1024) {
      showMsg("配置文件体积超过 2MB 限制", "destructive");
      return;
    }
    try {
      const text = await file.text();
      await importRawOVPN(text, file.name);
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "读取本地文件失败", "destructive");
    } finally {
      if (fileInputRef.current) {
        fileInputRef.current.value = "";
      }
    }
  };

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setDraggingFile(false);
    void handleFilesSelected(e.dataTransfer.files);
  };

  const handleToggleProfileConnection = async (profile: OpenVPNProfile, wantConnect: boolean) => {
    if (wantConnect && !privileged) {
      requestPrivilege();
      return;
    }
    setBusyProfileId(profile.id);
    try {
      await api("/api/openvpn", "POST", {
        active_profile_id: profile.id,
        enabled: wantConnect,
      });
      await refreshStatus();
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "切换专网状态失败", "destructive");
    } finally {
      setBusyProfileId(null);
    }
  };

  const handleReconnect = async (profileId: string) => {
    if (!privileged) {
      requestPrivilege();
      return;
    }
    setBusyProfileId(profileId);
    try {
      await api("/api/openvpn", "POST", {
        active_profile_id: profileId,
        enabled: true,
        reconnect: true,
      });
      await refreshStatus();
      showMsg("已触发专网重连", "success");
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "重连专网失败", "destructive");
    } finally {
      setBusyProfileId(null);
    }
  };

  const handleChangeRoutePolicy = async (profile: OpenVPNProfile, nextPolicy: VPNRoutePolicy) => {
    const cur = profile.route_policy === "full" ? "full" : "split";
    if (cur === nextPolicy) return;
    setBusyProfileId(profile.id);
    try {
      await api("/api/openvpn", "POST", {
        id: profile.id,
        route_policy: nextPolicy,
      });
      await refreshStatus();
      showMsg(
        nextPolicy === "full" ? "已切换为接管全局网关模式" : "已切换为遵循服务端专网分流规则",
        "success"
      );
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "更新分流范围失败", "destructive");
    } finally {
      setBusyProfileId(null);
    }
  };

  const handleSaveCredentials = async (profile: OpenVPNProfile) => {
    const draft = drafts[profile.id];
    if (!draft) return;
    if (profile.needs_user_pass && !draft.username.trim()) {
      showMsg("请输入专网认证账号", "warning");
      return;
    }
    if (profile.needs_key_pass && !draft.keyPassphrase.trim()) {
      showMsg("请输入私钥解密口令", "warning");
      return;
    }
    setBusyProfileId(profile.id);
    try {
      await api("/api/openvpn", "POST", {
        id: profile.id,
        active_profile_id: profile.id,
        username: draft.username.trim(),
        password: draft.password,
        key_passphrase: draft.keyPassphrase,
        enabled: privileged ? true : config?.enabled,
      });
      await refreshStatus();
      showMsg("专网认证信息已保存", "success");
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "保存认证信息失败", "destructive");
    } finally {
      setBusyProfileId(null);
    }
  };

  const handleSaveExtraRules = async (profile: OpenVPNProfile) => {
    const draft = drafts[profile.id];
    if (!draft) return;
    setBusyProfileId(profile.id);
    try {
      await api("/api/openvpn", "POST", {
        id: profile.id,
        extra_domains: splitCleanLines(draft.extraDomainsText),
        extra_cidrs: splitCleanLines(draft.extraCIDRsText),
      });
      await refreshStatus();
      showMsg("已保存附加专网域名与网段", "success");
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "保存附加规则失败", "destructive");
    } finally {
      setBusyProfileId(null);
    }
  };

  const handleDeleteProfile = async (profile: OpenVPNProfile) => {
    setBusyProfileId(profile.id);
    try {
      await api(`/api/openvpn?id=${encodeURIComponent(profile.id)}`, "DELETE");
      await Promise.all([refreshStatus(), loadDiscovered()]);
      showMsg(`已移除专网配置 ${profile.name}`, "success");
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "移除专网配置失败", "destructive");
    } finally {
      setBusyProfileId(null);
    }
  };

  const updateDraft = (profileId: string, patch: Partial<ProfileDraft>) => {
    setDrafts((prev) => ({
      ...prev,
      [profileId]: {
        username: prev[profileId]?.username ?? "",
        password: prev[profileId]?.password ?? "",
        keyPassphrase: prev[profileId]?.keyPassphrase ?? "",
        extraDomainsText: prev[profileId]?.extraDomainsText ?? "",
        extraCIDRsText: prev[profileId]?.extraCIDRsText ?? "",
        ...patch,
      },
    }));
  };

  return (
    <div
      onDragOver={(e) => {
        e.preventDefault();
        if (!draggingFile) setDraggingFile(true);
      }}
      onDragLeave={(e) => {
        if (e.currentTarget === e.target) {
          setDraggingFile(false);
        }
      }}
      onDrop={handleDrop}
      className={`space-y-3 rounded-xl transition-colors ${
        draggingFile ? "ring-2 ring-primary/45 bg-primary/[0.02]" : ""
      }`}
    >
      <input
        ref={fileInputRef}
        type="file"
        accept=".ovpn,.conf,text/plain"
        className="hidden"
        onChange={(e) => void handleFilesSelected(e.target.files)}
      />

      {!privileged && profiles.length > 0 && (
        <div className="flex items-center justify-between gap-3 rounded-xl border border-amber-500/35 bg-amber-500/[0.07] px-3.5 py-2.5">
          <div className="flex min-w-0 items-center gap-2 text-xs text-amber-800 dark:text-amber-300">
            <ShieldAlert className="h-4 w-4 shrink-0" />
            <span className="truncate">
              {isIOS
                ? "专网白名单分流与内网绕行保护需要授权 VPN 隧道后生效"
                : isWindows
                  ? "专网虚拟网卡与系统路由表需要管理员模式才能接管"
                  : "专网虚拟网卡与 Split-DNS 路由需要完成系统授权后生效"}
            </span>
          </div>
          <Button size="sm" variant="outline" className="h-7 shrink-0 text-xs" onClick={requestPrivilege}>
            {isIOS ? "授权隧道" : isWindows ? "启用管理员" : "开启授权"}
          </Button>
        </div>
      )}

      {unimportedDiscovered.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5 rounded-xl border bg-muted/25 px-3.5 py-2.5">
          <span className="mr-1 flex items-center gap-1.5 text-[11px] font-medium text-muted-foreground">
            <FileText className="h-3.5 w-3.5" />
            本机发现配置
          </span>
          {unimportedDiscovered.map((item) => (
            <button
              key={item.path}
              type="button"
              disabled={importing}
              onClick={() => void handleImportLocalDiscovered(item)}
              data-tip="一键导入本机配置文件"
              data-tip-desc={`${item.source} / ${item.server || item.name}`}
              className="inline-flex max-w-[280px] items-center gap-1.5 rounded-lg border bg-background px-2.5 py-1 text-[11px] font-medium hover:border-primary/40 hover:bg-primary/5 transition-colors cursor-pointer disabled:opacity-60"
            >
              <Plus className="h-3 w-3 shrink-0 text-primary" />
              <span className="truncate">{item.name}</span>
              <Badge variant="secondary" className="shrink-0 px-1.5 py-0 text-[9.5px] font-normal">
                {item.source}
              </Badge>
            </button>
          ))}
        </div>
      )}

      {profiles.length === 0 ? (
        <Card
          className={`border-dashed transition-colors ${
            draggingFile ? "border-primary bg-primary/[0.04]" : ""
          }`}
        >
          <CardContent className="flex flex-col items-center justify-center gap-3 py-12 text-center">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border bg-muted/40 text-muted-foreground">
              <Network className="h-5 w-5" />
            </div>
            <div className="space-y-1">
              <div className="text-sm font-medium">导入 OpenVPN 专网配置</div>
              <div className="text-xs text-muted-foreground">
                支持拖入 .ovpn 单文件配置，自动识别服务端推送的内网网段、白名单路由与内部 DNS
              </div>
            </div>
            <div className="flex flex-wrap items-center justify-center gap-2 pt-1">
              <Button size="sm" disabled={importing} onClick={openFilePicker}>
                {importing ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Upload className="h-3.5 w-3.5" />
                )}
                选择 .ovpn 文件
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={importing}
                onClick={() => setPasteMode((v) => !v)}
              >
                <FileText className="h-3.5 w-3.5" />
                粘贴配置内容
              </Button>
            </div>

            {pasteMode && (
              <div className="mt-2 w-full max-w-xl space-y-2.5 rounded-xl border bg-background p-3.5 text-left">
                <div className="space-y-1">
                  <Label className="text-xs">配置名称</Label>
                  <Input
                    value={pasteName}
                    onChange={(e) => setPasteName(e.target.value)}
                    placeholder="办公内网"
                    className="h-8 text-xs"
                  />
                </div>
                <div className="space-y-1">
                  <Label className="text-xs">OpenVPN 配置文本</Label>
                  <Textarea
                    rows={5}
                    value={pasteContent}
                    onChange={(e) => setPasteContent(e.target.value)}
                    placeholder={"client\nremote vpn.example.com 1194"}
                    className="font-mono text-xs"
                  />
                </div>
                <div className="flex justify-end gap-2">
                  <Button size="sm" variant="ghost" onClick={() => setPasteMode(false)}>
                    取消
                  </Button>
                  <Button
                    size="sm"
                    disabled={importing || !pasteContent.trim()}
                    onClick={() => void importRawOVPN(pasteContent, undefined, pasteName)}
                  >
                    {importing && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                    导入配置
                  </Button>
                </div>
              </div>
            )}
          </CardContent>
        </Card>
      ) : (
        <div className="space-y-3">
          {profiles.map((p) => {
            const isSelected = p.id === activeProfileId;
            const isActiveRunning = ovpnEnabled && isSelected;
            const st = isSelected ? runtimeStatus : undefined;
            const liveState = isActiveRunning ? st?.state || "connecting" : "disconnected";
            const isBusy = busyProfileId === p.id;
            const policy: VPNRoutePolicy = p.route_policy === "full" ? "full" : "split";
            const draft = drafts[p.id] || {
              username: p.username || "",
              password: p.password || "",
              keyPassphrase: p.key_passphrase || "",
              extraDomainsText: (p.extra_domains || []).join("\n"),
              extraCIDRsText: (p.extra_cidrs || []).join("\n"),
            };

            const pushedRoutes = isActiveRunning ? st?.pushed_routes || [] : [];
            const effectiveRoutes = isActiveRunning ? st?.effective_routes || p.extra_cidrs || [] : p.extra_cidrs || [];
            const dnsServers = isActiveRunning ? st?.dns_servers || [] : [];
            const dnsDomains = isActiveRunning ? st?.dns_domains || p.extra_domains || [] : p.extra_domains || [];
            const ruleSummaryCount = effectiveRoutes.length + dnsDomains.length;
            const isRulesOpen = Boolean(expandedRules[p.id]);

            const cardBorderClass =
              liveState === "connected"
                ? "border-emerald-500/45 bg-emerald-500/[0.03]"
                : liveState === "connecting" || liveState === "reconnecting"
                  ? "border-sky-500/40 bg-sky-500/[0.02]"
                  : liveState === "auth_failed" || liveState === "error"
                    ? "border-rose-500/40 bg-rose-500/[0.02]"
                    : "";

            return (
              <Card key={p.id} className={cardBorderClass}>
                <CardContent className="p-4 space-y-3">
                  {/* Row 1: Identity & Switch */}
                  <div className="flex items-center justify-between gap-3">
                    <div className="flex min-w-0 flex-wrap items-center gap-2">
                      <span className="truncate text-sm font-semibold tracking-tight">{p.name}</span>
                      <Badge variant="secondary" className="px-1.5 py-0 font-mono text-[10px] uppercase">
                        {p.proto || "udp"}
                      </Badge>
                      <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground">
                        {p.server}:{p.port}
                      </span>
                      {liveState === "connected" && (
                        <Badge variant="success" className="px-1.5 py-0 text-[10.5px]">
                          已连接
                        </Badge>
                      )}
                      {(liveState === "connecting" || liveState === "reconnecting") && (
                        <Badge variant="outline" className="gap-1 border-sky-500/40 bg-sky-500/10 px-1.5 py-0 text-[10.5px] text-sky-700 dark:text-sky-300">
                          <Loader2 className="h-2.5 w-2.5 animate-spin" />
                          {liveState === "reconnecting" ? "重连中" : "连接中"}
                        </Badge>
                      )}
                      {(liveState === "auth_failed" || liveState === "error") && (
                        <Badge variant="destructive" className="px-1.5 py-0 text-[10.5px]">
                          {liveState === "auth_failed" ? "认证失败" : "连接异常"}
                        </Badge>
                      )}
                    </div>

                    <div className="flex shrink-0 items-center gap-1.5">
                      {isActiveRunning && (
                        <Button
                          size="icon"
                          variant="ghost"
                          className="h-7 w-7"
                          disabled={isBusy}
                          data-tip="重新建立专网连接"
                          onClick={() => void handleReconnect(p.id)}
                        >
                          <RefreshCw className={`h-3.5 w-3.5 ${isBusy ? "animate-spin" : ""}`} />
                        </Button>
                      )}
                      <Switch
                        checked={isActiveRunning}
                        disabled={isBusy}
                        onCheckedChange={(checked) => void handleToggleProfileConnection(p, checked)}
                        aria-label={`连接专网 ${p.name}`}
                      />
                      <Button
                        size="icon"
                        variant="ghost"
                        className="h-7 w-7 text-destructive hover:text-destructive"
                        disabled={isBusy}
                        data-tip="移除此专网配置"
                        onClick={() => void handleDeleteProfile(p)}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                  </div>

                  {/* Row 2: Live Tunnel Telemetry or Error */}
                  {isActiveRunning && st && (
                    <div className="space-y-2">
                      {(st.virtual_ip || st.interface || st.up_bytes > 0 || st.down_bytes > 0) && (
                        <div className="flex flex-wrap items-center gap-2 rounded-lg border bg-background/70 px-3 py-2 text-xs">
                          {st.virtual_ip && (
                            <div className="inline-flex items-center gap-1.5">
                              <span className="text-muted-foreground">虚拟 IP</span>
                              <span className="rounded bg-emerald-500/10 px-1.5 py-0.5 font-mono font-medium text-emerald-700 dark:text-emerald-300">
                                {st.virtual_ip}
                              </span>
                            </div>
                          )}
                          {st.gateway_ip && (
                            <div className="inline-flex items-center gap-1.5">
                              <span className="text-muted-foreground">专网网关</span>
                              <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px]">
                                {st.gateway_ip}
                              </span>
                            </div>
                          )}
                          {st.interface && (
                            <div className="inline-flex items-center gap-1.5">
                              <span className="text-muted-foreground">隧道网卡</span>
                              <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px]">
                                {st.interface}
                              </span>
                            </div>
                          )}
                          {st.connected_at && (
                            <div className="inline-flex items-center gap-1.5">
                              <span className="text-muted-foreground">连通时刻</span>
                              <span className="font-mono text-[11px]">{st.connected_at}</span>
                            </div>
                          )}
                          <div className="ml-auto inline-flex items-center gap-2.5 font-mono text-[11px] tabular-nums">
                            <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
                              <ArrowDown className="h-3 w-3" />
                              {formatBytes(st.down_bytes)}
                            </span>
                            <span className="inline-flex items-center gap-1 text-sky-600 dark:text-sky-400">
                              <ArrowUp className="h-3 w-3" />
                              {formatBytes(st.up_bytes)}
                            </span>
                          </div>
                        </div>
                      )}

                      {st.last_error && (
                        <div className="flex items-center justify-between gap-2 rounded-lg border border-rose-500/35 bg-rose-500/[0.06] px-3 py-2 text-xs text-rose-700 dark:text-rose-300">
                          <span className="min-w-0 break-all">{st.last_error}</span>
                          <Button
                            size="sm"
                            variant="outline"
                            className="h-6 shrink-0 px-2 text-[11px]"
                            disabled={isBusy}
                            onClick={() => void handleReconnect(p.id)}
                          >
                            重试连接
                          </Button>
                        </div>
                      )}
                    </div>
                  )}

                  {/* Row 3: Conditional Credentials (only if required by .ovpn) */}
                  {(p.needs_user_pass || p.needs_key_pass) && (
                    <div className="rounded-lg border bg-muted/20 p-3 space-y-2.5">
                      <div className="flex items-center gap-1.5 text-xs font-medium">
                        <KeyRound className="h-3.5 w-3.5 text-muted-foreground" />
                        <span>专网认证凭据</span>
                      </div>
                      <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                        {p.needs_user_pass && (
                          <>
                            <Input
                              value={draft.username}
                              onChange={(e) => updateDraft(p.id, { username: e.target.value })}
                              placeholder="专网账号"
                              className="h-8 text-xs"
                            />
                            <Input
                              type="password"
                              value={draft.password}
                              onChange={(e) => updateDraft(p.id, { password: e.target.value })}
                              placeholder="专网密码"
                              className="h-8 text-xs"
                            />
                          </>
                        )}
                        {p.needs_key_pass && (
                          <Input
                            type="password"
                            value={draft.keyPassphrase}
                            onChange={(e) => updateDraft(p.id, { keyPassphrase: e.target.value })}
                            placeholder="私钥解密口令"
                            className="h-8 text-xs"
                          />
                        )}
                        <div className="flex items-center">
                          <Button
                            size="sm"
                            className="h-8 text-xs"
                            disabled={isBusy}
                            onClick={() => void handleSaveCredentials(p)}
                          >
                            <Check className="h-3.5 w-3.5" />
                            保存凭据
                          </Button>
                        </div>
                      </div>
                    </div>
                  )}

                  {/* Row 4: Route Policy & Collapsible Rules Drawer */}
                  <div className="flex flex-wrap items-center justify-between gap-2 border-t pt-2.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-[11px] font-medium text-muted-foreground">分流范围</span>
                      <div className="inline-flex items-center rounded-lg bg-muted p-0.5">
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => void handleChangeRoutePolicy(p, "split")}
                          data-tip="仅将服务端推送的内网网段、白名单公网 IP 与内部域名走专网，其余流量正常走家宽或常规代理"
                          className={`rounded-md px-2.5 py-1 text-[11px] font-medium transition-colors cursor-pointer ${
                            policy === "split"
                              ? "bg-background text-foreground shadow-sm"
                              : "text-muted-foreground hover:text-foreground"
                          }`}
                        >
                          遵循内网推送
                        </button>
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => void handleChangeRoutePolicy(p, "full")}
                          data-tip="允许服务端下发的默认网关接管全机默认流量"
                          className={`rounded-md px-2.5 py-1 text-[11px] font-medium transition-colors cursor-pointer ${
                            policy === "full"
                              ? "bg-background text-foreground shadow-sm"
                              : "text-muted-foreground hover:text-foreground"
                          }`}
                        >
                          接管全局网关
                        </button>
                      </div>
                      {isActiveRunning && st?.ignored_redirect_gateway && (
                        <Badge
                          variant="outline"
                          className="px-1.5 py-0 text-[10px] font-normal text-muted-foreground"
                          data-tip="服务端推送了全局默认网关，已按当前专网分流策略自动过滤，避免劫持日常流量"
                        >
                          已过滤全局网关劫持
                        </Badge>
                      )}
                    </div>

                    <Button
                      type="button"
                      size="sm"
                      variant="ghost"
                      className="h-7 gap-1.5 px-2 text-xs text-muted-foreground hover:text-foreground"
                      onClick={() =>
                        setExpandedRules((prev) => ({
                          ...prev,
                          [p.id]: !prev[p.id],
                        }))
                      }
                    >
                      <span>专网规则与附加路由</span>
                      {ruleSummaryCount > 0 && (
                        <Badge variant="secondary" className="px-1.5 py-0 font-mono text-[10px]">
                          {ruleSummaryCount}
                        </Badge>
                      )}
                      {isRulesOpen ? (
                        <ChevronUp className="h-3.5 w-3.5" />
                      ) : (
                        <ChevronDown className="h-3.5 w-3.5" />
                      )}
                    </Button>
                  </div>

                  {isRulesOpen && (
                    <div className="space-y-3 rounded-xl border bg-muted/20 p-3">
                      {isActiveRunning && (pushedRoutes.length > 0 || dnsServers.length > 0 || dnsDomains.length > 0) && (
                        <div className="space-y-2 border-b pb-2.5">
                          {(dnsServers.length > 0 || dnsDomains.length > 0) && (
                            <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                              <span className="font-medium text-muted-foreground mr-1">内部 DNS</span>
                              {dnsServers.map((ns) => (
                                <span
                                  key={ns}
                                  className="rounded border bg-background px-1.5 py-0.5 font-mono text-[10.5px]"
                                >
                                  {ns}
                                </span>
                              ))}
                              {dnsDomains.map((dom) => (
                                <Badge
                                  key={dom}
                                  variant="outline"
                                  className="bg-background px-1.5 py-0 font-mono text-[10.5px] font-normal"
                                >
                                  {dom}
                                </Badge>
                              ))}
                            </div>
                          )}

                          {pushedRoutes.length > 0 && (
                            <div className="space-y-1">
                              <div className="flex items-center gap-1.5 text-[11px]">
                                <span className="font-medium text-muted-foreground">服务端下发路由</span>
                                <Badge variant="secondary" className="px-1.5 py-0 font-mono text-[10px]">
                                  {pushedRoutes.length}
                                </Badge>
                              </div>
                              <div className="flex max-h-28 flex-wrap gap-1 overflow-y-auto pr-1">
                                {pushedRoutes.map((cidr) => (
                                  <span
                                    key={cidr}
                                    className="rounded border bg-background px-1.5 py-0.5 font-mono text-[10.5px] text-foreground/90"
                                  >
                                    {cidr}
                                  </span>
                                ))}
                              </div>
                            </div>
                          )}
                        </div>
                      )}

                      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                        <div className="space-y-1">
                          <Label className="text-[11px] text-muted-foreground">
                            附加专网域名
                          </Label>
                          <Textarea
                            rows={2}
                            value={draft.extraDomainsText}
                            onChange={(e) => updateDraft(p.id, { extraDomainsText: e.target.value })}
                            placeholder={"corp.example.com\ngit.internal.lan"}
                            className="font-mono text-xs bg-background"
                          />
                        </div>
                        <div className="space-y-1">
                          <Label className="text-[11px] text-muted-foreground">
                            附加专网网段与 IP
                          </Label>
                          <Textarea
                            rows={2}
                            value={draft.extraCIDRsText}
                            onChange={(e) => updateDraft(p.id, { extraCIDRsText: e.target.value })}
                            placeholder={"10.20.0.0/16\n203.0.113.10/32"}
                            className="font-mono text-xs bg-background"
                          />
                        </div>
                      </div>

                      <div className="flex justify-end">
                        <Button
                          size="sm"
                          variant="outline"
                          className="h-7 text-xs bg-background"
                          disabled={isBusy}
                          onClick={() => void handleSaveExtraRules(p)}
                        >
                          {isBusy ? (
                            <Loader2 className="h-3 w-3 animate-spin" />
                          ) : (
                            <Check className="h-3 w-3" />
                          )}
                          保存附加规则
                        </Button>
                      </div>
                    </div>
                  )}
                </CardContent>
              </Card>
            );
          })}
        </div>
      )}
    </div>
  );
}
