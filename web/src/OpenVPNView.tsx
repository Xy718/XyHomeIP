import {
  type DragEvent,
  type MouseEvent as ReactMouseEvent,
  type MutableRefObject,
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
} from "react";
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
  ShieldCheck,
  Terminal,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import type { NotifyVariant } from "@/components/ui/notify";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { startSerialPollLoop } from "@/polling";
import type {
  DiscoveredLocalOVPN,
  IntranetProtocol,
  IntranetSpeedPoint,
  OpenVPNConfig,
  OpenVPNProfile,
  OpenVPNRuntimeStatus,
  SSHAuthType,
  VPNRoutePolicy,
  VPNTunnelInfo,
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
  sshAuthType: SSHAuthType;
  sshPrivateKey: string;
  extraDomainsText: string;
  extraCIDRsText: string;
}

type CreateTab = "config_file" | "ssh";

export interface OpenVPNViewProps {
  config?: OpenVPNConfig;
  runtimeStatus?: OpenVPNRuntimeStatus;
  externalTunnels?: VPNTunnelInfo[];
  privileged: boolean;
  tunActive?: boolean;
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

function resolveProfileProtocol(typeRaw?: string): IntranetProtocol {
  const lower = (typeRaw || "").trim().toLowerCase();
  if (lower === "wireguard" || lower === "wg") return "wireguard";
  if (lower === "ssh") return "ssh";
  return "openvpn";
}

function protocolDisplayLabel(proto: IntranetProtocol): string {
  switch (proto) {
    case "wireguard":
      return "WireGuard";
    case "ssh":
      return "SSH 跳板";
    default:
      return "OpenVPN";
  }
}

function protocolBadgeClass(proto: IntranetProtocol): string {
  switch (proto) {
    case "wireguard":
      return "border-indigo-500/35 bg-indigo-500/10 text-indigo-700 dark:text-indigo-300";
    case "ssh":
      return "border-teal-500/35 bg-teal-500/10 text-teal-700 dark:text-teal-300";
    default:
      return "border-sky-500/35 bg-sky-500/10 text-sky-700 dark:text-sky-300";
  }
}

function IntranetSpeedChart({
  history,
  liveDownBps,
  liveUpBps,
  totalDownBytes,
  totalUpBytes,
  formatBytes,
}: {
  history?: IntranetSpeedPoint[];
  liveDownBps?: number;
  liveUpBps?: number;
  totalDownBytes: number;
  totalUpBytes: number;
  formatBytes: (bytes?: number) => string;
}) {
  const gradUid = useId().replace(/[^a-zA-Z0-9_-]/g, "");
  const dlGradId = `ovpnDlGrad-${gradUid}`;
  const ulGradId = `ovpnUlGrad-${gradUid}`;
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const formatRate = useCallback(
    (bps?: number) => {
      const v = bps && bps > 0 ? bps : 0;
      if (v === 0) return "0 B/s";
      return `${formatBytes(v)}/s`;
    },
    [formatBytes]
  );

  const slots = 60;
  const padded = useMemo(() => {
    const src = history || [];
    const tail = src.slice(-slots);
    const padCount = Math.max(0, slots - tail.length);
    const empty: IntranetSpeedPoint = { time: "", up_bps: 0, down_bps: 0 };
    return [...Array.from({ length: padCount }, () => empty), ...tail];
  }, [history]);

  const downSeries = useMemo(() => padded.map((p) => (p.down_bps > 0 ? p.down_bps : 0)), [padded]);
  const upSeries = useMemo(() => padded.map((p) => (p.up_bps > 0 ? p.up_bps : 0)), [padded]);
  const peakBps = useMemo(
    () => Math.max(0, liveDownBps || 0, liveUpBps || 0, ...downSeries, ...upSeries),
    [downSeries, liveDownBps, liveUpBps, upSeries]
  );
  const scaleCeil = Math.max(4 * 1024, peakBps);

  const w = 360;
  const h = 76;
  const topPad = 14;
  const bottomPad = 3;
  const usableH = h - topPad - bottomPad;

  const valueToY = (v: number) => h - bottomPad - Math.min(1, Math.max(0, v) / scaleCeil) * usableH;

  const buildPath = (vals: number[]) =>
    vals
      .map((v, i) => {
        const x = (i / (slots - 1)) * w;
        const y = valueToY(v);
        return `${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(" ");

  const downLine = buildPath(downSeries);
  const downArea = `${downLine} L${w},${h} L0,${h} Z`;
  const upLine = buildPath(upSeries);
  const upArea = `${upLine} L${w},${h} L0,${h} Z`;

  const handleMouseMove = (e: ReactMouseEvent<HTMLDivElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    if (rect.width <= 0) return;
    const ratio = Math.min(1, Math.max(0, (e.clientX - rect.left) / rect.width));
    setHoverIdx(Math.round(ratio * (slots - 1)));
  };

  const hoveredPoint = hoverIdx !== null ? padded[hoverIdx] : null;
  const hoverPctX = hoverIdx !== null ? (hoverIdx / (slots - 1)) * 100 : 0;
  const hoverDownPctY = hoveredPoint ? (valueToY(hoveredPoint.down_bps) / h) * 100 : 0;
  const hoverUpPctY = hoveredPoint ? (valueToY(hoveredPoint.up_bps) / h) * 100 : 0;

  return (
    <div className="space-y-2 border-t border-border/60 pt-2.5">
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1.5">
        <div className="flex flex-wrap items-center gap-x-5 gap-y-1">
          <div className="inline-flex items-center gap-1.5">
            <ArrowDown className="h-3.5 w-3.5 shrink-0 text-emerald-500" />
            <span className="text-[11px] font-medium text-muted-foreground">下行</span>
            <span className="font-mono text-sm font-bold tabular-nums text-emerald-600 dark:text-emerald-400">
              {formatRate(liveDownBps)}
            </span>
            <code className="rounded bg-muted px-1.5 py-0 font-mono text-[10px] tabular-nums text-muted-foreground">
              累计 {formatBytes(totalDownBytes)}
            </code>
          </div>

          <div className="inline-flex items-center gap-1.5">
            <ArrowUp className="h-3.5 w-3.5 shrink-0 text-sky-500" />
            <span className="text-[11px] font-medium text-muted-foreground">上行</span>
            <span className="font-mono text-sm font-bold tabular-nums text-sky-600 dark:text-sky-400">
              {formatRate(liveUpBps)}
            </span>
            <code className="rounded bg-muted px-1.5 py-0 font-mono text-[10px] tabular-nums text-muted-foreground">
              累计 {formatBytes(totalUpBytes)}
            </code>
          </div>
        </div>

        <div className="ml-auto inline-flex items-center gap-1.5 text-[11px]">
          {hoveredPoint && hoveredPoint.time ? (
            <>
              <code className="rounded bg-muted px-1.5 py-0 font-mono text-[10px] tabular-nums text-foreground">
                {hoveredPoint.time}
              </code>
              <span className="font-mono text-[11px] tabular-nums text-emerald-600 dark:text-emerald-400">
                {formatRate(hoveredPoint.down_bps)}
              </span>
              <span className="text-muted-foreground">/</span>
              <span className="font-mono text-[11px] tabular-nums text-sky-600 dark:text-sky-400">
                {formatRate(hoveredPoint.up_bps)}
              </span>
            </>
          ) : (
            <>
              <span className="text-[11px] text-muted-foreground">60s 峰值</span>
              <code className="rounded bg-muted px-1.5 py-0 font-mono text-[10px] tabular-nums text-foreground/85">
                {formatRate(peakBps)}
              </code>
            </>
          )}
        </div>
      </div>

      <div
        onMouseMove={handleMouseMove}
        onMouseLeave={() => setHoverIdx(null)}
        className="relative h-[76px] w-full overflow-hidden rounded-md border border-border/50 bg-muted/25 select-none cursor-crosshair"
      >
        <svg viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none" className="h-full w-full">
          <defs>
            <linearGradient id={dlGradId} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="rgb(16 185 129)" stopOpacity="0.30" />
              <stop offset="100%" stopColor="rgb(16 185 129)" stopOpacity="0.02" />
            </linearGradient>
            <linearGradient id={ulGradId} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="rgb(14 165 233)" stopOpacity="0.20" />
              <stop offset="100%" stopColor="rgb(14 165 233)" stopOpacity="0.01" />
            </linearGradient>
          </defs>
          <line
            x1="0"
            y1={(h * 0.35).toFixed(1)}
            x2={w}
            y2={(h * 0.35).toFixed(1)}
            stroke="currentColor"
            strokeOpacity="0.08"
            strokeDasharray="3 3"
            vectorEffect="non-scaling-stroke"
          />
          <line
            x1="0"
            y1={(h * 0.68).toFixed(1)}
            x2={w}
            y2={(h * 0.68).toFixed(1)}
            stroke="currentColor"
            strokeOpacity="0.08"
            strokeDasharray="3 3"
            vectorEffect="non-scaling-stroke"
          />
          <path d={upArea} fill={`url(#${ulGradId})`} />
          <path d={downArea} fill={`url(#${dlGradId})`} />
          <path
            d={upLine}
            fill="none"
            stroke="rgb(14 165 233)"
            strokeWidth="1.3"
            strokeOpacity="0.9"
            vectorEffect="non-scaling-stroke"
          />
          <path
            d={downLine}
            fill="none"
            stroke="rgb(16 185 129)"
            strokeWidth="1.65"
            vectorEffect="non-scaling-stroke"
          />
          {hoverIdx !== null && (
            <line
              x1={((hoverIdx / (slots - 1)) * w).toFixed(1)}
              y1="0"
              x2={((hoverIdx / (slots - 1)) * w).toFixed(1)}
              y2={h}
              stroke="currentColor"
              strokeOpacity="0.28"
              strokeDasharray="2 2"
              vectorEffect="non-scaling-stroke"
            />
          )}
        </svg>

        {hoveredPoint && (
          <>
            <span
              style={{ left: `${hoverPctX}%`, top: `${hoverUpPctY}%` }}
              className="pointer-events-none absolute h-2 w-2 -translate-x-1/2 -translate-y-1/2 rounded-full border border-background bg-sky-500 shadow-sm"
            />
            <span
              style={{ left: `${hoverPctX}%`, top: `${hoverDownPctY}%` }}
              className="pointer-events-none absolute h-2 w-2 -translate-x-1/2 -translate-y-1/2 rounded-full border border-background bg-emerald-500 shadow-sm"
            />
          </>
        )}

        <span className="pointer-events-none absolute left-1.5 top-1 rounded bg-background/75 px-1 py-0 font-mono text-[9.5px] tabular-nums text-muted-foreground/80 backdrop-blur-[1px]">
          {formatRate(scaleCeil)}
        </span>
      </div>
    </div>
  );
}

export function OpenVPNView({
  config,
  runtimeStatus,
  externalTunnels = [],
  privileged,
  tunActive = false,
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
  const sshKeyFileInputRef = useRef<HTMLInputElement | null>(null);
  const [discovered, setDiscovered] = useState<DiscoveredLocalOVPN[]>([]);
  const [draggingFile, setDraggingFile] = useState(false);
  const [importing, setImporting] = useState(false);

  // Unified Add Panel state (auto-shown in empty state, or toggled by header "添加专网")
  const [createPanelOpen, setCreatePanelOpen] = useState(false);
  const [createTab, setCreateTab] = useState<CreateTab>("config_file");
  const [pasteMode, setPasteMode] = useState(false);
  const [pasteName, setPasteName] = useState("");
  const [pasteContent, setPasteContent] = useState("");

  // SSH creation form state
  const [sshName, setSshName] = useState("");
  const [sshServer, setSshServer] = useState("");
  const [sshPort, setSshPort] = useState("22");
  const [sshUsername, setSshUsername] = useState("");
  const [sshAuthType, setSshAuthType] = useState<SSHAuthType>("key");
  const [sshPrivateKey, setSshPrivateKey] = useState("");
  const [sshKeyFileName, setSshKeyFileName] = useState("");
  const [sshKeyPassphrase, setSshKeyPassphrase] = useState("");
  const [sshPassword, setSshPassword] = useState("");
  const [sshCIDRsText, setSshCIDRsText] = useState("");
  const [sshDomainsText, setSshDomainsText] = useState("");

  const [busyProfileId, setBusyProfileId] = useState<string | null>(null);
  const [expandedRules, setExpandedRules] = useState<Record<string, boolean>>({});
  const [expandedCreds, setExpandedCreds] = useState<Record<string, boolean>>({});
  const [drafts, setDrafts] = useState<Record<string, ProfileDraft>>({});
  const [fastTelemetry, setFastTelemetry] = useState<OpenVPNRuntimeStatus | null>(null);

  const profiles = useMemo(() => config?.profiles || [], [config?.profiles]);
  const activeProfileId = config?.active_profile_id || profiles[0]?.id || "";
  const ovpnEnabled = Boolean(config?.enabled && profiles.length > 0);

  useEffect(() => {
    if (!ovpnEnabled) {
      setFastTelemetry(null);
      return;
    }
    const pollTelemetry = async () => {
      try {
        const res = await api<{ ok: boolean; openvpn_status?: OpenVPNRuntimeStatus }>(
          "/api/openvpn?telemetry=1",
          "GET"
        );
        if (res.openvpn_status) {
          setFastTelemetry(res.openvpn_status);
        }
      } catch {
        // ignore transient background telemetry errors
      }
    };
    return startSerialPollLoop(pollTelemetry, 1000, { immediate: true });
  }, [api, ovpnEnabled, activeProfileId]);

  const effectiveRuntimeStatus = useMemo(() => {
    if (
      ovpnEnabled &&
      fastTelemetry &&
      (!activeProfileId || !fastTelemetry.active_profile_id || fastTelemetry.active_profile_id === activeProfileId)
    ) {
      return fastTelemetry;
    }
    return runtimeStatus;
  }, [activeProfileId, fastTelemetry, ovpnEnabled, runtimeStatus]);

  const activeProfile = useMemo(
    () => profiles.find((p) => p.id === activeProfileId) || profiles[0],
    [profiles, activeProfileId]
  );

  const openFilePicker = useCallback(() => {
    fileInputRef.current?.click();
  }, []);

  const triggerAddPanel = useCallback(() => {
    if (profiles.length === 0) {
      if (createTab === "config_file") {
        openFilePicker();
      }
      return;
    }
    setCreatePanelOpen((prev) => !prev);
  }, [profiles.length, createTab, openFilePicker]);

  useEffect(() => {
    if (importTriggerRef) {
      importTriggerRef.current = triggerAddPanel;
    }
    return () => {
      if (importTriggerRef) {
        importTriggerRef.current = null;
      }
    };
  }, [importTriggerRef, triggerAddPanel]);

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
        const defaultAuth: SSHAuthType = p.ssh_auth_type === "password" ? "password" : "key";
        next[p.id] = {
          username: existing ? existing.username : p.username || "",
          password: existing ? existing.password : p.password || "",
          keyPassphrase: existing ? existing.keyPassphrase : p.key_passphrase || "",
          sshAuthType: existing ? existing.sshAuthType : defaultAuth,
          sshPrivateKey: existing ? existing.sshPrivateKey : "",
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

  const visibleExternalTunnels = useMemo(() => {
    const managedIface = (effectiveRuntimeStatus?.interface || "").trim().toLowerCase();
    return externalTunnels.filter((vt) => {
      const iface = (vt.interface || "").trim();
      if (!iface) return false;
      if (managedIface && iface.toLowerCase() === managedIface) return false;
      if ((vt.owner_name || "").trim().startsWith("内网专网")) return false;
      return (vt.routes?.length || 0) > 0 || (vt.dns_domains?.length || 0) > 0;
    });
  }, [externalTunnels, effectiveRuntimeStatus?.interface]);

  const hasActiveExternalOpenVPN = useMemo(
    () => visibleExternalTunnels.some((vt) => /openvpn|tunnelblick|viscosity/i.test(vt.owner_name || "")),
    [visibleExternalTunnels]
  );

  const parsedSshCIDRCount = useMemo(() => splitCleanLines(sshCIDRsText).length, [sshCIDRsText]);
  const parsedSshDomainCount = useMemo(() => splitCleanLines(sshDomainsText).length, [sshDomainsText]);

  const importRawConfig = async (rawText: string, fileName?: string, explicitName?: string) => {
    const trimmed = rawText.trim();
    if (!trimmed) {
      showMsg("配置文件内容为空", "warning");
      return;
    }
    const isLikelyWG = /\[interface\]/i.test(trimmed) && /\[peer\]/i.test(trimmed);
    const shouldAutoConnect = isLikelyWG ? true : privileged && !hasActiveExternalOpenVPN;
    setImporting(true);
    try {
      const res = await api<OpenVPNAPIResponse>("/api/openvpn", "POST", {
        name: explicitName?.trim() || "",
        file_name: fileName || "",
        raw_config: trimmed,
        auto_connect: shouldAutoConnect,
      });
      setPasteContent("");
      setPasteName("");
      setPasteMode(false);
      setCreatePanelOpen(false);
      await refreshStatus();
      const protoLbl = isLikelyWG ? "WireGuard" : "OpenVPN";
      if (!isLikelyWG && hasActiveExternalOpenVPN) {
        showMsg(`已导入 ${protoLbl} 配置，请先断开外部 OpenVPN 客户端后再开启内置连接`, "warning");
      } else {
        showMsg(
          res.openvpn?.enabled ? `已导入 ${protoLbl} 配置并启动连接` : `已导入 ${protoLbl} 专网配置`,
          "success"
        );
      }
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "导入专网配置失败", "destructive");
    } finally {
      setImporting(false);
    }
  };

  const handleImportLocalDiscovered = async (item: DiscoveredLocalOVPN) => {
    const proto = resolveProfileProtocol(item.type);
    const shouldAutoConnect = proto === "wireguard" ? true : privileged && !hasActiveExternalOpenVPN;
    setImporting(true);
    try {
      const res = await api<OpenVPNAPIResponse>("/api/openvpn", "POST", {
        name: item.name,
        local_path: item.path,
        auto_connect: shouldAutoConnect,
      });
      await Promise.all([refreshStatus(), loadDiscovered()]);
      if (proto === "openvpn" && hasActiveExternalOpenVPN) {
        showMsg(`已导入 ${item.name}，请先断开外部 OpenVPN 客户端后再开启内置连接`, "warning");
      } else {
        showMsg(
          res.openvpn?.enabled ? `已导入 ${item.name} 并启动连接` : `已导入 ${item.name}`,
          "success"
        );
      }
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
      await importRawConfig(text, file.name);
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "读取本地文件失败", "destructive");
    } finally {
      if (fileInputRef.current) {
        fileInputRef.current.value = "";
      }
    }
  };

  const handleSSHKeyFileSelected = async (files: FileList | null) => {
    if (!files || files.length === 0) return;
    const file = files[0];
    if (file.size > 256 * 1024) {
      showMsg("SSH 私钥文件体积超出限制", "destructive");
      return;
    }
    try {
      const text = await file.text();
      setSshPrivateKey(text.trim());
      setSshKeyFileName(file.name);
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "读取私钥文件失败", "destructive");
    } finally {
      if (sshKeyFileInputRef.current) {
        sshKeyFileInputRef.current.value = "";
      }
    }
  };

  const handleCreateSSHProfile = async () => {
    const cleanSrv = sshServer.trim();
    if (!cleanSrv) {
      showMsg("请填写 SSH 跳板机地址", "warning");
      return;
    }
    const portNum = Number.parseInt(sshPort.trim() || "22", 10);
    if (!Number.isFinite(portNum) || portNum <= 0 || portNum > 65535) {
      showMsg("SSH 端口无效，请填写 1 到 65535", "warning");
      return;
    }
    const cleanUser = sshUsername.trim();
    if (!cleanUser) {
      showMsg("请填写 SSH 登录用户名", "warning");
      return;
    }
    if (sshAuthType === "key" && !sshPrivateKey.trim()) {
      showMsg("请读取或粘贴 SSH 私钥内容", "warning");
      return;
    }
    if (sshAuthType === "password" && !sshPassword) {
      showMsg("请填写 SSH 登录密码", "warning");
      return;
    }
    const cidrs = splitCleanLines(sshCIDRsText);
    const domains = splitCleanLines(sshDomainsText);
    if (cidrs.length === 0 && domains.length === 0) {
      showMsg("请至少填写一个目标内网网段或内部域名", "warning");
      return;
    }

    setImporting(true);
    try {
      await api<OpenVPNAPIResponse>("/api/openvpn", "POST", {
        type: "ssh",
        name: sshName.trim(),
        server: cleanSrv,
        port: portNum,
        username: cleanUser,
        ssh_auth_type: sshAuthType,
        ssh_private_key: sshAuthType === "key" ? sshPrivateKey.trim() : undefined,
        key_passphrase: sshAuthType === "key" ? sshKeyPassphrase : undefined,
        password: sshAuthType === "password" ? sshPassword : undefined,
        extra_cidrs: cidrs,
        extra_domains: domains,
        auto_connect: true,
      });
      setSshName("");
      setSshServer("");
      setSshPort("22");
      setSshUsername("");
      setSshPrivateKey("");
      setSshKeyFileName("");
      setSshKeyPassphrase("");
      setSshPassword("");
      setSshCIDRsText("");
      setSshDomainsText("");
      setCreatePanelOpen(false);
      await refreshStatus();
      showMsg("已创建 SSH 跳板隧道并启动连接", "success");
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "创建 SSH 跳板隧道失败", "destructive");
    } finally {
      setImporting(false);
    }
  };

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setDraggingFile(false);
    void handleFilesSelected(e.dataTransfer.files);
  };

  const handleToggleProfileConnection = async (profile: OpenVPNProfile, wantConnect: boolean) => {
    const proto = resolveProfileProtocol(profile.type);
    if (wantConnect && proto === "openvpn" && !privileged) {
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

  const handleReconnect = async (profile: OpenVPNProfile) => {
    const proto = resolveProfileProtocol(profile.type);
    if (proto === "openvpn" && !privileged) {
      requestPrivilege();
      return;
    }
    setBusyProfileId(profile.id);
    try {
      await api("/api/openvpn", "POST", {
        active_profile_id: profile.id,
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
        nextPolicy === "full" ? "已切换为接管全局网关模式" : "已切换为专网内网分流模式",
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
    const proto = resolveProfileProtocol(profile.type);

    if (proto === "ssh") {
      if (!draft.username.trim()) {
        showMsg("请填写 SSH 登录用户名", "warning");
        return;
      }
      if (draft.sshAuthType === "key" && !profile.has_ssh_private_key && !draft.sshPrivateKey.trim()) {
        showMsg("请粘贴或读取 SSH 私钥", "warning");
        return;
      }
      setBusyProfileId(profile.id);
      try {
        await api("/api/openvpn", "POST", {
          id: profile.id,
          active_profile_id: profile.id,
          username: draft.username.trim(),
          ssh_auth_type: draft.sshAuthType,
          ssh_private_key: draft.sshAuthType === "key" && draft.sshPrivateKey.trim() ? draft.sshPrivateKey.trim() : undefined,
          key_passphrase: draft.keyPassphrase,
          password: draft.password,
          enabled: true,
        });
        updateDraft(profile.id, { sshPrivateKey: "" });
        setExpandedCreds((prev) => ({ ...prev, [profile.id]: false }));
        await refreshStatus();
        showMsg("SSH 认证凭据已更新", "success");
      } catch (e) {
        showMsg(e instanceof Error ? e.message : "保存 SSH 凭据失败", "destructive");
      } finally {
        setBusyProfileId(null);
      }
      return;
    }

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
      showMsg("专网认证凭据已保存", "success");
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
      showMsg("已保存专网域名与路由网段", "success");
    } catch (e) {
      showMsg(e instanceof Error ? e.message : "保存路由规则失败", "destructive");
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
        sshAuthType: prev[profileId]?.sshAuthType ?? "key",
        sshPrivateKey: prev[profileId]?.sshPrivateKey ?? "",
        extraDomainsText: prev[profileId]?.extraDomainsText ?? "",
        extraCIDRsText: prev[profileId]?.extraCIDRsText ?? "",
        ...patch,
      },
    }));
  };

  const renderCreationCard = (isStandalone: boolean) => (
    <Card
      className={`${isStandalone ? "border-dashed" : ""} transition-colors ${
        draggingFile && createTab === "config_file" ? "border-primary bg-primary/[0.04]" : ""
      }`}
    >
      <CardContent className="p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="inline-flex items-center rounded-lg bg-muted p-0.5">
            <button
              type="button"
              onClick={() => setCreateTab("config_file")}
              className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
                createTab === "config_file"
                  ? "bg-background text-foreground shadow-sm"
                  : "text-muted-foreground hover:text-foreground"
              }`}
            >
              <FileText className="h-3.5 w-3.5" />
              <span>配置文件导入</span>
              <code className="rounded bg-muted/80 px-1.5 py-0 font-mono text-[10px] text-muted-foreground">
                WireGuard / OpenVPN
              </code>
            </button>
            <button
              type="button"
              onClick={() => setCreateTab("ssh")}
              className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
                createTab === "ssh"
                  ? "bg-background text-foreground shadow-sm"
                  : "text-muted-foreground hover:text-foreground"
              }`}
            >
              <Terminal className="h-3.5 w-3.5" />
              <span>SSH 跳板隧道</span>
            </button>
          </div>

          {!isStandalone && (
            <Button
              size="icon"
              variant="ghost"
              className="h-7 w-7 text-muted-foreground"
              data-tip="收起新建面板"
              onClick={() => setCreatePanelOpen(false)}
            >
              <X className="h-3.5 w-3.5" />
            </Button>
          )}
        </div>

        {createTab === "config_file" ? (
          <div className={`flex flex-col items-center justify-center gap-3 ${isStandalone ? "py-8" : "py-4"} text-center`}>
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border bg-muted/40 text-muted-foreground">
              <Network className="h-5 w-5" />
            </div>
            <div className="space-y-1">
              <div className="text-sm font-medium">导入 WireGuard 或 OpenVPN 专网配置</div>
              <div className="text-xs text-muted-foreground">
                支持拖入 .conf 与 .ovpn 配置文件，自动识别协议、内网网段与内部 DNS 分流规则
              </div>
            </div>
            <div className="flex flex-wrap items-center justify-center gap-2 pt-1">
              <Button size="sm" disabled={importing} onClick={openFilePicker}>
                {importing ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Upload className="h-3.5 w-3.5" />
                )}
                选择配置文件
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={importing}
                onClick={() => setPasteMode((v) => !v)}
              >
                <FileText className="h-3.5 w-3.5" />
                粘贴配置文本
              </Button>
            </div>

            {pasteMode && (
              <div className="mt-2 w-full max-w-xl space-y-2.5 rounded-xl border bg-background p-3.5 text-left">
                <div className="space-y-1">
                  <div className="flex items-center justify-between">
                    <Label className="text-xs">配置名称</Label>
                    <span className="text-[10.5px] text-muted-foreground">可选</span>
                  </div>
                  <Input
                    value={pasteName}
                    onChange={(e) => setPasteName(e.target.value)}
                    placeholder="研发专网"
                    className="h-8 text-xs"
                  />
                </div>
                <div className="space-y-1">
                  <div className="flex items-center justify-between">
                    <Label className="text-xs">配置内容</Label>
                    <span className="text-[10.5px] text-muted-foreground">自动识别 WireGuard 与 OpenVPN</span>
                  </div>
                  <Textarea
                    rows={5}
                    value={pasteContent}
                    onChange={(e) => setPasteContent(e.target.value)}
                    placeholder={"[Interface]\nAddress = 10.7.0.2/24"}
                    className="font-mono text-xs"
                  />
                </div>
                <div className="flex justify-end gap-2">
                  <Button size="sm" variant="outline" onClick={() => setPasteMode(false)}>
                    取消
                  </Button>
                  <Button
                    size="sm"
                    disabled={importing || !pasteContent.trim()}
                    onClick={() => void importRawConfig(pasteContent, undefined, pasteName)}
                  >
                    {importing && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                    导入配置
                  </Button>
                </div>
              </div>
            )}
          </div>
        ) : (
          <div className="space-y-3">
            <input
              ref={sshKeyFileInputRef}
              type="file"
              className="hidden"
              onChange={(e) => void handleSSHKeyFileSelected(e.target.files)}
            />

            <div className="grid grid-cols-1 sm:grid-cols-12 gap-2.5">
              <div className="sm:col-span-4 space-y-1">
                <div className="flex items-center justify-between">
                  <Label className="text-xs">专网名称</Label>
                  <span className="text-[10.5px] text-muted-foreground">可选</span>
                </div>
                <Input
                  value={sshName}
                  onChange={(e) => setSshName(e.target.value)}
                  placeholder="研发跳板机"
                  className="h-8 text-xs"
                />
              </div>
              <div className="sm:col-span-5 space-y-1">
                <Label className="text-xs">跳板机地址</Label>
                <Input
                  value={sshServer}
                  onChange={(e) => setSshServer(e.target.value)}
                  placeholder="bastion.example.com"
                  className="h-8 font-mono text-xs"
                />
              </div>
              <div className="sm:col-span-3 space-y-1">
                <Label className="text-xs">SSH 端口</Label>
                <Input
                  value={sshPort}
                  onChange={(e) => setSshPort(e.target.value)}
                  placeholder="22"
                  className="h-8 font-mono text-xs"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-12 gap-2.5">
              <div className="sm:col-span-4 space-y-1">
                <Label className="text-xs">登录用户名</Label>
                <Input
                  value={sshUsername}
                  onChange={(e) => setSshUsername(e.target.value)}
                  placeholder="ops"
                  className="h-8 font-mono text-xs"
                />
              </div>
              <div className="sm:col-span-8 space-y-1">
                <Label className="text-xs">认证方式</Label>
                <div className="flex flex-wrap items-center gap-2">
                  <div className="inline-flex items-center rounded-lg bg-muted p-0.5">
                    <button
                      type="button"
                      onClick={() => setSshAuthType("key")}
                      className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                        sshAuthType === "key"
                          ? "bg-background text-foreground shadow-sm"
                          : "text-muted-foreground hover:text-foreground"
                      }`}
                    >
                      SSH 私钥
                    </button>
                    <button
                      type="button"
                      onClick={() => setSshAuthType("password")}
                      className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                        sshAuthType === "password"
                          ? "bg-background text-foreground shadow-sm"
                          : "text-muted-foreground hover:text-foreground"
                      }`}
                    >
                      密码认证
                    </button>
                  </div>

                  {sshAuthType === "key" && (
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      className="h-8 text-xs"
                      onClick={() => sshKeyFileInputRef.current?.click()}
                    >
                      <KeyRound className="h-3.5 w-3.5" />
                      <span>读取私钥文件</span>
                      {sshKeyFileName && (
                        <code className="rounded bg-muted px-1.5 py-0 font-mono text-[10px]">
                          {sshKeyFileName}
                        </code>
                      )}
                    </Button>
                  )}
                </div>
              </div>
            </div>

            {sshAuthType === "key" ? (
              <div className="grid grid-cols-1 sm:grid-cols-12 gap-2.5">
                <div className="sm:col-span-8 space-y-1">
                  <div className="flex items-center justify-between">
                    <Label className="text-xs">SSH 私钥内容</Label>
                    <span className="text-[10.5px] text-muted-foreground">本机 0600 独立加密隔离存储</span>
                  </div>
                  <Textarea
                    rows={3}
                    value={sshPrivateKey}
                    onChange={(e) => setSshPrivateKey(e.target.value)}
                    placeholder="粘贴 OpenSSH 或 PEM 格式私钥内容"
                    className="font-mono text-xs"
                  />
                </div>
                <div className="sm:col-span-4 space-y-1">
                  <div className="flex items-center justify-between">
                    <Label className="text-xs">私钥口令</Label>
                    <span className="text-[10.5px] text-muted-foreground">无口令留空</span>
                  </div>
                  <Input
                    type="password"
                    value={sshKeyPassphrase}
                    onChange={(e) => setSshKeyPassphrase(e.target.value)}
                    placeholder="私钥解密口令"
                    className="h-8 text-xs"
                  />
                </div>
              </div>
            ) : (
              <div className="space-y-1 max-w-sm">
                <Label className="text-xs">SSH 登录密码</Label>
                <Input
                  type="password"
                  value={sshPassword}
                  onChange={(e) => setSshPassword(e.target.value)}
                  placeholder="输入跳板机密码"
                  className="h-8 text-xs"
                />
              </div>
            )}

            <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5 border-t pt-2.5">
              <div className="space-y-1">
                <div className="flex items-center justify-between">
                  <div className="inline-flex items-center gap-1.5">
                    <Label className="text-xs">目标内网网段与 IP</Label>
                    {parsedSshCIDRCount > 0 && (
                      <code className="rounded bg-muted px-1.5 py-0 font-mono text-[10px] tabular-nums">
                        {parsedSshCIDRCount}
                      </code>
                    )}
                  </div>
                  <span className="text-[10.5px] text-muted-foreground">每行一个 CIDR 或 IP</span>
                </div>
                <Textarea
                  rows={2}
                  value={sshCIDRsText}
                  onChange={(e) => setSshCIDRsText(e.target.value)}
                  placeholder={"10.20.0.0/16\n172.16.0.0/12"}
                  className="font-mono text-xs"
                />
              </div>

              <div className="space-y-1">
                <div className="flex items-center justify-between">
                  <div className="inline-flex items-center gap-1.5">
                    <Label className="text-xs">内部专网域名</Label>
                    {parsedSshDomainCount > 0 && (
                      <code className="rounded bg-muted px-1.5 py-0 font-mono text-[10px] tabular-nums">
                        {parsedSshDomainCount}
                      </code>
                    )}
                  </div>
                  <span className="text-[10.5px] text-muted-foreground">由跳板机远端解析</span>
                </div>
                <Textarea
                  rows={2}
                  value={sshDomainsText}
                  onChange={(e) => setSshDomainsText(e.target.value)}
                  placeholder={"git.corp.internal\nrds.vpc.local"}
                  className="font-mono text-xs"
                />
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-1">
              {!isStandalone && (
                <Button size="sm" variant="outline" onClick={() => setCreatePanelOpen(false)}>
                  取消
                </Button>
              )}
              <Button size="sm" disabled={importing} onClick={() => void handleCreateSSHProfile()}>
                {importing ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Check className="h-3.5 w-3.5" />}
                保存并连接
              </Button>
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );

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

      {!privileged && profiles.length > 0 && resolveProfileProtocol(activeProfile?.type) === "openvpn" && (
        <div className="flex items-center justify-between gap-3 rounded-xl border border-amber-500/35 bg-amber-500/[0.07] px-3.5 py-2.5">
          <div className="flex min-w-0 items-center gap-2 text-xs text-amber-800 dark:text-amber-300">
            <ShieldAlert className="h-4 w-4 shrink-0" />
            <span className="truncate">
              {isIOS
                ? "OpenVPN 专网网卡与内网绕行保护需要授权 VPN 隧道后生效"
                : isWindows
                  ? "OpenVPN 虚拟网卡与系统路由表需要管理员模式才能接管"
                  : "OpenVPN 虚拟网卡与 Split-DNS 路由需要完成系统授权后生效"}
            </span>
          </div>
          <Button size="sm" variant="outline" className="h-7 shrink-0 text-xs" onClick={requestPrivilege}>
            {isIOS ? "授权隧道" : isWindows ? "启用管理员" : "开启授权"}
          </Button>
        </div>
      )}

      {visibleExternalTunnels.length > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-emerald-500/25 bg-emerald-500/[0.04] px-3.5 py-2.5">
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-800 dark:text-emerald-300">
              <ShieldCheck className="h-3.5 w-3.5 shrink-0" />
              <span>外部专网在线</span>
            </span>
            {visibleExternalTunnels.map((vt) => (
              <div
                key={vt.interface}
                data-tip="已自动将该专网网卡的下发路由与内部 DNS 置于最高优先级保护，不被家宽或代理覆盖"
                data-tip-desc={`${vt.owner_name || "外部专网"} / ${vt.interface}`}
                className="inline-flex items-center gap-1.5 rounded-lg border bg-background/80 px-2 py-0.5 text-[11px]"
              >
                <span className="font-medium">{vt.owner_name || "外部专网"}</span>
                <code className="rounded bg-muted px-1.5 py-0 font-mono text-[10px] text-muted-foreground">
                  {vt.interface}
                </code>
                {(vt.routes?.length || 0) > 0 && (
                  <code className="rounded bg-muted px-1.5 py-0 font-mono text-[10px] tabular-nums text-muted-foreground">
                    {vt.routes.length} 条路由
                  </code>
                )}
              </div>
            ))}
          </div>
          <Badge variant="outline" className="border-emerald-500/35 text-[10px] font-normal text-emerald-700 dark:text-emerald-300">
            自动绕行保护中
          </Badge>
        </div>
      )}

      {ovpnEnabled && resolveProfileProtocol(activeProfile?.type) === "openvpn" && hasActiveExternalOpenVPN && (
        <div className="flex items-center gap-2 rounded-xl border border-amber-500/35 bg-amber-500/[0.07] px-3.5 py-2.5 text-xs text-amber-800 dark:text-amber-300">
          <ShieldAlert className="h-4 w-4 shrink-0" />
          <span>
            检测到外部 OpenVPN 客户端同时在线，同一专网证书重复拨号会引发服务端顶号与系统路由表冲突，建议先断开外部客户端
          </span>
        </div>
      )}

      {unimportedDiscovered.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5 rounded-xl border bg-muted/25 px-3.5 py-2.5">
          <span className="mr-1 flex items-center gap-1.5 text-[11px] font-medium text-muted-foreground">
            <FileText className="h-3.5 w-3.5" />
            本机发现配置
          </span>
          {unimportedDiscovered.map((item) => {
            const discProto = resolveProfileProtocol(item.type);
            return (
              <button
                key={item.path}
                type="button"
                disabled={importing}
                onClick={() => void handleImportLocalDiscovered(item)}
                data-tip="一键导入本机专网配置"
                data-tip-desc={`${protocolDisplayLabel(discProto)} / ${item.source} / ${item.server || item.name}`}
                className="inline-flex max-w-[300px] items-center gap-1.5 rounded-lg border bg-background px-2.5 py-1 text-[11px] font-medium hover:border-primary/40 hover:bg-primary/5 transition-colors cursor-pointer disabled:opacity-60"
              >
                <Plus className="h-3 w-3 shrink-0 text-primary" />
                <span className="truncate">{item.name}</span>
                <Badge variant="outline" className={`shrink-0 px-1.5 py-0 text-[9.5px] font-normal ${protocolBadgeClass(discProto)}`}>
                  {protocolDisplayLabel(discProto)}
                </Badge>
                <Badge variant="secondary" className="shrink-0 px-1.5 py-0 text-[9.5px] font-normal">
                  {item.source}
                </Badge>
              </button>
            );
          })}
        </div>
      )}

      {profiles.length > 0 && createPanelOpen && renderCreationCard(false)}

      {profiles.length === 0 ? (
        renderCreationCard(true)
      ) : (
        <div className="space-y-3">
          {profiles.map((p) => {
            const proto = resolveProfileProtocol(p.type);
            const isSelected = p.id === activeProfileId;
            const isActiveRunning = ovpnEnabled && isSelected;
            const st = isSelected ? effectiveRuntimeStatus : undefined;
            const liveState = isActiveRunning ? st?.state || "connecting" : "disconnected";
            const isBusy = busyProfileId === p.id;
            const policy: VPNRoutePolicy = p.route_policy === "full" ? "full" : "split";
            const draft = drafts[p.id] || {
              username: p.username || "",
              password: p.password || "",
              keyPassphrase: p.key_passphrase || "",
              sshAuthType: (p.ssh_auth_type === "password" ? "password" : "key") as SSHAuthType,
              sshPrivateKey: "",
              extraDomainsText: (p.extra_domains || []).join("\n"),
              extraCIDRsText: (p.extra_cidrs || []).join("\n"),
            };

            const pushedRoutes = isActiveRunning
              ? st?.pushed_routes || []
              : proto === "wireguard"
                ? p.wg_allowed_ips || []
                : [];
            const effectiveRoutes = isActiveRunning
              ? st?.effective_routes || p.extra_cidrs || []
              : proto === "wireguard"
                ? [...new Set([...(p.wg_allowed_ips || []), ...(p.extra_cidrs || [])])]
                : p.extra_cidrs || [];
            const dnsServers = isActiveRunning ? st?.dns_servers || p.wg_dns || [] : p.wg_dns || [];
            const dnsDomains = isActiveRunning ? st?.dns_domains || p.extra_domains || [] : p.extra_domains || [];
            const ruleSummaryCount = effectiveRoutes.length + dnsDomains.length;
            const isRulesOpen = Boolean(expandedRules[p.id]);
            const showOpenVPNCreds = proto === "openvpn" && Boolean(p.needs_user_pass || p.needs_key_pass);
            const showSSHCreds = proto === "ssh" && (liveState === "auth_failed" || Boolean(expandedCreds[p.id]));

            const splitLabel =
              proto === "openvpn" ? "遵循内网推送" : proto === "wireguard" ? "仅内网网段" : "仅指定内网";

            const cardBorderClass =
              liveState === "connected"
                ? "border-emerald-500/45 bg-emerald-500/[0.03]"
                : liveState === "connecting" || liveState === "reconnecting"
                  ? "border-sky-500/40 bg-sky-500/[0.02]"
                  : liveState === "auth_failed" || liveState === "error"
                    ? "border-rose-500/40 bg-rose-500/[0.02]"
                    : "";

            const endpointLabel =
              proto === "ssh" && p.username
                ? `${p.username}@${p.server}:${p.port}`
                : `${p.server}:${p.port}`;

            return (
              <Card key={p.id} className={cardBorderClass}>
                <CardContent className="p-4 space-y-3">
                  {/* Row 1: Identity & Switch */}
                  <div className="flex items-center justify-between gap-3">
                    <div className="flex min-w-0 flex-wrap items-center gap-2">
                      <span className="truncate text-sm font-semibold tracking-tight">{p.name}</span>
                      <Badge variant="outline" className={`px-1.5 py-0 text-[10.5px] font-medium ${protocolBadgeClass(proto)}`}>
                        {protocolDisplayLabel(proto)}
                      </Badge>
                      <code className="rounded bg-muted px-1.5 py-0 font-mono text-[10px] uppercase text-muted-foreground">
                        {p.proto || "udp"}
                      </code>
                      <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground">
                        {endpointLabel}
                      </code>
                      {proto === "wireguard" && p.wg_address && !isActiveRunning && (
                        <code className="rounded bg-muted/70 px-1.5 py-0.5 font-mono text-[10.5px] text-muted-foreground">
                          {p.wg_address}
                        </code>
                      )}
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
                      {proto === "ssh" && (
                        <Button
                          size="icon"
                          variant="ghost"
                          className="h-7 w-7"
                          disabled={isBusy}
                          data-tip="编辑 SSH 认证凭据"
                          onClick={() =>
                            setExpandedCreds((prev) => ({
                              ...prev,
                              [p.id]: !prev[p.id],
                            }))
                          }
                        >
                          <KeyRound className="h-3.5 w-3.5" />
                        </Button>
                      )}
                      {isActiveRunning && (
                        <Button
                          size="icon"
                          variant="ghost"
                          className="h-7 w-7"
                          disabled={isBusy}
                          data-tip="重新建立专网连接"
                          onClick={() => void handleReconnect(p)}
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

                  {/* Row 2: Live Tunnel Telemetry, Real-Time Speed Chart & Error */}
                  {isActiveRunning && st && (
                    <div className="space-y-2">
                      {(st.virtual_ip ||
                        st.interface ||
                        st.local_proxy_port ||
                        liveState === "connected" ||
                        st.up_bytes > 0 ||
                        st.down_bytes > 0) && (
                        <div className="rounded-lg border bg-background/70 px-3 py-2.5 text-xs">
                          <div className="flex flex-wrap items-center gap-2">
                            {st.virtual_ip && (
                              <div className="inline-flex items-center gap-1.5">
                                <span className="text-muted-foreground">虚拟 IP</span>
                                <code className="rounded bg-emerald-500/10 px-1.5 py-0.5 font-mono font-medium text-emerald-700 dark:text-emerald-300">
                                  {st.virtual_ip}
                                </code>
                              </div>
                            )}
                            {st.gateway_ip && (
                              <div className="inline-flex items-center gap-1.5">
                                <span className="text-muted-foreground">专网网关</span>
                                <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px]">
                                  {st.gateway_ip}
                                </code>
                              </div>
                            )}
                            {proto === "openvpn" && st.interface && (
                              <div className="inline-flex items-center gap-1.5">
                                <span className="text-muted-foreground">隧道网卡</span>
                                <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px]">
                                  {st.interface}
                                </code>
                              </div>
                            )}
                            {(proto === "wireguard" || proto === "ssh") && st.local_proxy_port && (
                              <div className="inline-flex items-center gap-1.5">
                                <span className="text-muted-foreground">接管范围</span>
                                <Badge
                                  variant="secondary"
                                  className="px-1.5 py-0 text-[10.5px] font-normal"
                                  data-tip={
                                    tunActive
                                      ? "TUN 虚拟网卡与系统代理均已激活，终端工具、数据库客户端与浏览器均可直连内网"
                                      : "当前通过系统代理接管浏览器与应用专网流量；开启左下角 TUN 网卡可支持终端 SSH 与数据库全局直连"
                                  }
                                >
                                  {tunActive ? "TUN 全局与系统代理" : "系统代理分流"}
                                </Badge>
                              </div>
                            )}
                            {proto === "wireguard" && st.handshake_at && (
                              <div className="inline-flex items-center gap-1.5">
                                <span className="text-muted-foreground">最近握手</span>
                                <code className="font-mono text-[11px]">{st.handshake_at}</code>
                              </div>
                            )}
                            {proto === "ssh" && st.ssh_fingerprint && (
                              <div
                                className="inline-flex items-center gap-1.5"
                                data-tip="远端跳板机公钥指纹"
                                data-tip-desc={st.ssh_fingerprint}
                              >
                                <span className="text-muted-foreground">主机指纹</span>
                                <code className="max-w-[160px] truncate rounded bg-muted px-1.5 py-0.5 font-mono text-[10.5px]">
                                  {st.ssh_fingerprint}
                                </code>
                              </div>
                            )}
                            {st.connected_at && (
                              <div className="inline-flex items-center gap-1.5">
                                <span className="text-muted-foreground">连通时刻</span>
                                <code className="font-mono text-[11px]">{st.connected_at}</code>
                              </div>
                            )}
                            {liveState !== "connected" && (st.up_bytes > 0 || st.down_bytes > 0) && (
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
                            )}
                          </div>

                          {(liveState === "connected" || (st.history?.length || 0) > 0) && (
                            <div className="mt-2">
                              <IntranetSpeedChart
                                history={st.history}
                                liveDownBps={st.down_bps}
                                liveUpBps={st.up_bps}
                                totalDownBytes={st.down_bytes}
                                totalUpBytes={st.up_bytes}
                                formatBytes={formatBytes}
                              />
                            </div>
                          )}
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
                            onClick={() => void handleReconnect(p)}
                          >
                            重试连接
                          </Button>
                        </div>
                      )}
                    </div>
                  )}

                  {/* Row 3a: Conditional OpenVPN Credentials */}
                  {showOpenVPNCreds && (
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

                  {/* Row 3b: Conditional SSH Credentials Editor */}
                  {showSSHCreds && (
                    <div className="rounded-lg border bg-muted/20 p-3 space-y-2.5">
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center gap-1.5 text-xs font-medium">
                          <KeyRound className="h-3.5 w-3.5 text-muted-foreground" />
                          <span>SSH 跳板认证凭据</span>
                        </div>
                        <div className="inline-flex items-center rounded-md bg-muted p-0.5">
                          <button
                            type="button"
                            onClick={() => updateDraft(p.id, { sshAuthType: "key" })}
                            className={`rounded px-2 py-0.5 text-[11px] font-medium cursor-pointer ${
                              draft.sshAuthType === "key" ? "bg-background shadow-sm" : "text-muted-foreground"
                            }`}
                          >
                            SSH 私钥
                          </button>
                          <button
                            type="button"
                            onClick={() => updateDraft(p.id, { sshAuthType: "password" })}
                            className={`rounded px-2 py-0.5 text-[11px] font-medium cursor-pointer ${
                              draft.sshAuthType === "password" ? "bg-background shadow-sm" : "text-muted-foreground"
                            }`}
                          >
                            密码认证
                          </button>
                        </div>
                      </div>

                      <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                        <Input
                          value={draft.username}
                          onChange={(e) => updateDraft(p.id, { username: e.target.value })}
                          placeholder="登录用户名"
                          className="h-8 font-mono text-xs"
                        />
                        {draft.sshAuthType === "password" ? (
                          <Input
                            type="password"
                            value={draft.password}
                            onChange={(e) => updateDraft(p.id, { password: e.target.value })}
                            placeholder="SSH 登录密码"
                            className="h-8 text-xs"
                          />
                        ) : (
                          <Input
                            type="password"
                            value={draft.keyPassphrase}
                            onChange={(e) => updateDraft(p.id, { keyPassphrase: e.target.value })}
                            placeholder="私钥口令，无口令留空"
                            className="h-8 text-xs"
                          />
                        )}
                        <div className="flex items-center gap-1.5">
                          <Button
                            size="sm"
                            className="h-8 text-xs"
                            disabled={isBusy}
                            onClick={() => void handleSaveCredentials(p)}
                          >
                            <Check className="h-3.5 w-3.5" />
                            保存并重连
                          </Button>
                        </div>
                      </div>

                      {draft.sshAuthType === "key" && (
                        <div className="space-y-1">
                          <div className="flex items-center justify-between">
                            <Label className="text-[11px] text-muted-foreground">更新私钥内容</Label>
                            <span className="text-[10.5px] text-muted-foreground">
                              {p.has_ssh_private_key ? "已存私钥，不修改可留空" : "请粘贴私钥 PEM"}
                            </span>
                          </div>
                          <Textarea
                            rows={2}
                            value={draft.sshPrivateKey}
                            onChange={(e) => updateDraft(p.id, { sshPrivateKey: e.target.value })}
                            placeholder="粘贴 OpenSSH 或 PEM 格式私钥内容"
                            className="font-mono text-xs bg-background"
                          />
                        </div>
                      )}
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
                          data-tip="仅将匹配的内网网段、白名单 IP 与内部域名走专网，其余流量正常走家宽或常规代理"
                          className={`rounded-md px-2.5 py-1 text-[11px] font-medium transition-colors cursor-pointer ${
                            policy === "split"
                              ? "bg-background text-foreground shadow-sm"
                              : "text-muted-foreground hover:text-foreground"
                          }`}
                        >
                          {splitLabel}
                        </button>
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => void handleChangeRoutePolicy(p, "full")}
                          data-tip="允许专网隧道接管全局默认流量"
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
                          data-tip="配置包含默认全局路由 0.0.0.0/0，已按当前内网分流策略自动过滤，避免劫持日常流量"
                        >
                          已过滤全局默认路由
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
                      <span>专网规则与目标路由</span>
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
                      {(pushedRoutes.length > 0 || dnsServers.length > 0 || dnsDomains.length > 0) && (
                        <div className="space-y-2 border-b pb-2.5">
                          {(dnsServers.length > 0 || dnsDomains.length > 0) && (
                            <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                              <span className="font-medium text-muted-foreground mr-1">
                                {proto === "ssh" ? "远端解析域名" : "内部 DNS"}
                              </span>
                              {dnsServers.map((ns) => (
                                <code
                                  key={ns}
                                  className="rounded border bg-background px-1.5 py-0.5 font-mono text-[10.5px]"
                                >
                                  {ns}
                                </code>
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
                                <span className="font-medium text-muted-foreground">
                                  {proto === "wireguard" ? "配置内网路由" : "服务端下发路由"}
                                </span>
                                <Badge variant="secondary" className="px-1.5 py-0 font-mono text-[10px]">
                                  {pushedRoutes.length}
                                </Badge>
                              </div>
                              <div className="flex max-h-28 flex-wrap gap-1 overflow-y-auto pr-1">
                                {pushedRoutes.map((cidr) => (
                                  <code
                                    key={cidr}
                                    className="rounded border bg-background px-1.5 py-0.5 font-mono text-[10.5px] text-foreground/90"
                                  >
                                    {cidr}
                                  </code>
                                ))}
                              </div>
                            </div>
                          )}
                        </div>
                      )}

                      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                        <div className="space-y-1">
                          <Label className="text-[11px] text-muted-foreground">
                            {proto === "ssh" ? "内部专网域名" : "附加专网域名"}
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
                            {proto === "ssh" ? "目标内网网段与 IP" : "附加专网网段与 IP"}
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
                          保存路由规则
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
