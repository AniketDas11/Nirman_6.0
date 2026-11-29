import React, { useEffect, useMemo, useState } from "react";
import {
    applyRemoteRemediation,
    checkAgentPreflight,
    deployHardenedShield,
    getCurrentUser,
    revokeHardenedShield,
    verifyHardenedShieldLive,
    type AgentPreflightResponse,
    type RemediateResponse,
    type ScanResponse,
    type ShieldDeployResponse,
    type ShieldLiveVerifyResponse,
} from "../lib/api";

interface PatchOption {
    id: string;
    label: string;
    codes: string[];
}

const AGENT_PATCH_CATALOG: PatchOption[] = [
    {
        id: "block_dotenv",
        label: "Block public access to /.env, /.git and sensitive dotfiles",
        codes: ["EXPOSED_SENSITIVE_FILE", "EXPOSED_DOTENV", "EXPOSED_GIT_HEAD"],
    },
    {
        id: "hsts",
        label: "Enable Strict-Transport-Security (HSTS)",
        codes: ["MISSING_HSTS", "WEAK_HSTS", "NO_HTTPS_REDIRECT"],
    },
    {
        id: "csp",
        label: "Deploy Content-Security-Policy (CSP)",
        codes: ["MISSING_CSP"],
    },
    {
        id: "security_headers",
        label: "Enable X-Frame-Options, X-Content-Type-Options & Referrer-Policy",
        codes: [
            "MISSING_X_FRAME_OPTIONS",
            "MISSING_X_CONTENT_TYPE_OPTIONS",
            "MISSING_NOSNIFF",
            "MISSING_REFERRER_POLICY",
        ],
    },
    {
        id: "secure_cookies",
        label: "Harden cookies with HttpOnly, Secure & SameSite",
        codes: ["INSECURE_COOKIE"],
    },
    {
        id: "hide_banner",
        label: "Suppress Server / X-Powered-By version headers",
        codes: ["SERVER_BANNER_LEAK", "VERBOSE_SERVER_BANNER", "POWERED_BY_EXPOSED"],
    },
    {
        id: "fix_html",
        label: "Upgrade plaintext HTML form & mixed-content script URLs to HTTPS",
        codes: ["INSECURE_FORM_ACTION", "MIXED_CONTENT_ACTIVE"],
    },
];

const CHECK_LABELS: Record<string, string> = {
    shield_active: "Shield Active",
    hsts_present: "HSTS Header",
    csp_present: "CSP Policy",
    x_frame_options_present: "Clickjacking Guard",
    nosniff_present: "MIME Nosniff",
    referrer_policy_present: "Referrer Policy",
    server_banner_stripped: "Banner Stripped",
    dotenv_blocked_404: "/.env Blocked (404)",
};

interface Props {
    scan: ScanResponse;
    onClose: () => void;
    onSuccess: (response: RemediateResponse, agentKeyUsed: string) => void;
    onShieldSuccess?: (response: ShieldDeployResponse) => void;
    onShieldRevoke?: () => void;
}

export const RemoteRemediateModal: React.FC<Props> = ({
    scan,
    onClose,
    onSuccess,
    onShieldSuccess,
    onShieldRevoke,
}) => {
    const failedCodes = useMemo(() => new Set(scan.findings.map((f) => f.code)), [scan.findings]);

    const initialSelected = useMemo(() => {
        const matched = AGENT_PATCH_CATALOG.filter((p) =>
            p.codes.some((c) => failedCodes.has(c))
        ).map((p) => p.id);
        return matched.length > 0 ? matched : AGENT_PATCH_CATALOG.map((p) => p.id);
    }, [failedCodes]);

    const manualOnlyFindings = useMemo(
        () => scan.findings.filter((f) => f.module === "dns" || f.module === "tls"),
        [scan.findings]
    );

    const [selectedPatches, setSelectedPatches] = useState<string[]>(initialSelected);
    const [preflight, setPreflight] = useState<AgentPreflightResponse | null>(null);
    const [preflightLoading, setPreflightLoading] = useState(true);
    const [mode, setMode] = useState<"edge_shield" | "origin_agent">("edge_shield");

    const [agentKey, setAgentKey] = useState("cg-demo-sharma-2026");
    const [approvedBy, setApprovedBy] = useState("Enterprise Owner");
    const [approved, setApproved] = useState(false);
    const [submitting, setSubmitting] = useState(false);
    const [error, setError] = useState<string | null>(null);

    const [shieldResult, setShieldResult] = useState<ShieldDeployResponse | null>(null);
    const [liveProof, setLiveProof] = useState<ShieldLiveVerifyResponse | null>(null);
    const [verifyingLive, setVerifyingLive] = useState(false);
    const [copied, setCopied] = useState(false);
    const [revoking, setRevoking] = useState(false);
    const [revoked, setRevoked] = useState(false);

    const originAgentVerified = preflight?.agent_installed === true;
    const activeMode = originAgentVerified && mode === "origin_agent" ? "origin_agent" : "edge_shield";

    useEffect(() => {
        let active = true;
        setPreflightLoading(true);

        checkAgentPreflight(scan.normalized_url)
            .then((res) => {
                if (!active) return;
                setPreflight(res);
                setMode(res.agent_installed ? "origin_agent" : "edge_shield");
            })
            .catch(() => {
                if (!active) return;
                setMode("edge_shield");
            })
            .finally(() => {
                if (active) setPreflightLoading(false);
            });

        getCurrentUser()
            .then((user) => {
                if (!active) return;
                setApprovedBy(`${user.full_name} (${user.email})`);
            })
            .catch(() => {});

        return () => {
            active = false;
        };
    }, [scan.normalized_url]);

    const runLiveVerification = async (shieldId: string) => {
        setVerifyingLive(true);
        try {
            const proof = await verifyHardenedShieldLive(shieldId);
            setLiveProof(proof);
        } catch (err) {
            setError(err instanceof Error ? err.message : "Live verification probe failed.");
        } finally {
            setVerifyingLive(false);
        }
    };

    const togglePatch = (id: string) => {
        setSelectedPatches((prev) =>
            prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
        );
    };

    const handleApply = async (e: React.FormEvent) => {
        e.preventDefault();
        if (mode === "origin_agent" && !originAgentVerified) {
            setMode("edge_shield");
            setError("Origin Agent not detected on target — using zero-touch Edge Shield");
            return;
        }
        if (!approved || selectedPatches.length === 0) return;
        setSubmitting(true);
        setError(null);

        try {
            if (activeMode === "origin_agent") {
                const response = await applyRemoteRemediation({
                    url: scan.normalized_url,
                    agent_key: agentKey.trim(),
                    approved: true,
                    patches: selectedPatches,
                    approved_by: approvedBy.trim() || "Enterprise Owner",
                    before_score: scan.score,
                });
                onSuccess(response, agentKey.trim());
                return;
            }

            const controls: Record<string, boolean> = {};
            for (const item of AGENT_PATCH_CATALOG) {
                controls[item.id] = selectedPatches.includes(item.id);
            }
            const deployed = await deployHardenedShield({
                url: scan.normalized_url,
                authorized: true,
                approved_by: approvedBy.trim() || "Enterprise Owner",
                controls,
            });
            setShieldResult(deployed);
            onShieldSuccess?.(deployed);
            void runLiveVerification(deployed.shield_id);
        } catch (err) {
            setError(err instanceof Error ? err.message : "Remediation failed.");
        } finally {
            setSubmitting(false);
        }
    };

    const handleCopyUrl = async () => {
        if (!shieldResult) return;
        try {
            await navigator.clipboard.writeText(shieldResult.fixed_website_url);
            setCopied(true);
            setTimeout(() => setCopied(false), 2000);
        } catch {
            // ignore clipboard errors
        }
    };

    const handleRevoke = async () => {
        if (!shieldResult) return;
        setRevoking(true);
        setError(null);
        try {
            await revokeHardenedShield(shieldResult.shield_id);
            setRevoked(true);
            setLiveProof(null);
            onShieldRevoke?.();
        } catch (err) {
            setError(err instanceof Error ? err.message : "Failed to revoke shield.");
        } finally {
            setRevoking(false);
        }
    };

    if (shieldResult) {
        const displayedHeaders =
            liveProof && Object.keys(liveProof.observed_security_headers).length > 0
                ? liveProof.observed_security_headers
                : shieldResult.injected_headers;

        return (
            <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4">
                <div className="max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-xl bg-white p-6 shadow-xl">
                    <div className="flex items-start justify-between gap-4 border-b border-slate-200 pb-4">
                        <div>
                            <span className="inline-block rounded bg-emerald-700 px-2.5 py-0.5 text-xs font-semibold text-white">
                                {revoked ? "Edge Shield Revoked" : "Fixed Website Ready — Live Edge Shield Active"}
                            </span>
                            <h3 className="mt-1.5 text-lg font-bold text-slate-900">
                                Hardened Live Endpoint for {shieldResult.domain}
                            </h3>
                            <p className="text-xs text-slate-600">{shieldResult.legal_notice}</p>
                        </div>
                        <button
                            type="button"
                            onClick={onClose}
                            className="rounded-md px-2.5 py-1 text-sm font-semibold text-slate-500 hover:bg-slate-100"
                        >
                            Close
                        </button>
                    </div>

                    <div className="mt-4 space-y-4">
                        <div className="grid gap-3 rounded-lg border border-emerald-200 bg-emerald-50 p-4 sm:grid-cols-3">
                            <div>
                                <div className="text-[11px] font-semibold uppercase text-emerald-800">
                                    Before Scan
                                </div>
                                <div className="mt-0.5 text-xl font-bold text-slate-900">
                                    {shieldResult.before_score}/100 ({shieldResult.before_grade})
                                </div>
                            </div>
                            <div>
                                <div className="text-[11px] font-semibold uppercase text-emerald-800">
                                    After Edge Shield
                                </div>
                                <div className="mt-0.5 text-xl font-bold text-emerald-700">
                                    {shieldResult.after_score}/100 ({shieldResult.after_grade})
                                </div>
                            </div>
                            <div>
                                <div className="text-[11px] font-semibold uppercase text-emerald-800">
                                    Improvement
                                </div>
                                <div className="mt-0.5 text-xl font-bold text-emerald-700">
                                    +{shieldResult.score_delta} pts ({shieldResult.fixed_codes.length} fixed)
                                </div>
                            </div>
                        </div>

                        <div className="rounded-lg border border-slate-200 bg-slate-50 p-4">
                            <div className="text-xs font-semibold uppercase tracking-wide text-slate-700">
                                Live Fixed Website URL (Multi-Page Navigation Enabled)
                            </div>
                            <div className="mt-2 flex flex-wrap items-center gap-2">
                                <code className="flex-1 break-all rounded border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900">
                                    {shieldResult.fixed_website_url}
                                </code>
                                <button
                                    type="button"
                                    onClick={handleCopyUrl}
                                    className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-100"
                                >
                                    {copied ? "Copied!" : "Copy URL"}
                                </button>
                                {!revoked && (
                                    <a
                                        href={shieldResult.fixed_website_url}
                                        target="_blank"
                                        rel="noopener noreferrer"
                                        className="rounded-lg bg-emerald-700 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-800"
                                    >
                                        Open Fixed Website ↗
                                    </a>
                                )}
                            </div>
                            <p className="mt-2 text-[11px] text-slate-600">
                                Same-domain links stay protected inside this live proxy. Open DevTools (F12 → Network) or visit{" "}
                                <code>{shieldResult.fixed_website_url}.env</code> to verify CWE-538 blocking.
                            </p>
                        </div>

                        {!revoked && (
                            <div className="rounded-lg border border-blue-200 bg-blue-50/70 p-4">
                                <div className="flex items-center justify-between gap-2">
                                    <div>
                                        <div className="text-xs font-semibold uppercase tracking-wide text-blue-900">
                                            Live Wire Verification (Real HTTP Probe)
                                        </div>
                                        <p className="text-[11px] text-blue-800">
                                            {verifyingLive
                                                ? "Probing live origin through CyberGuard Edge Shield..."
                                                : liveProof
                                                  ? `Origin HTTP ${liveProof.live_http_status} • /.env HTTP ${liveProof.dotenv_http_status} • ${liveProof.latency_ms} ms round-trip`
                                                  : "Run a live probe to verify active response headers over the wire."}
                                        </p>
                                    </div>
                                    <button
                                        type="button"
                                        disabled={verifyingLive}
                                        onClick={() => void runLiveVerification(shieldResult.shield_id)}
                                        className="rounded-md border border-blue-300 bg-white px-3 py-1.5 text-xs font-semibold text-blue-800 hover:bg-blue-100 disabled:opacity-50"
                                    >
                                        {verifyingLive ? "Probing..." : "Re-Verify Live"}
                                    </button>
                                </div>

                                {liveProof && (
                                    <div className="mt-3 flex flex-wrap gap-1.5">
                                        {Object.entries(liveProof.checks).map(([key, passed]) => (
                                            <span
                                                key={key}
                                                className={`rounded px-2 py-0.5 text-[11px] font-semibold ${
                                                    passed
                                                        ? "bg-emerald-100 text-emerald-800"
                                                        : "bg-slate-200 text-slate-700"
                                                }`}
                                            >
                                                {passed ? "✓" : "○"} {CHECK_LABELS[key] ?? key}
                                            </span>
                                        ))}
                                    </div>
                                )}
                            </div>
                        )}

                        {shieldResult.fixed_codes.length > 0 && (
                            <div>
                                <div className="mb-1.5 text-xs font-semibold uppercase tracking-wide text-slate-700">
                                    Resolved Vulnerabilities ({shieldResult.fixed_codes.length})
                                </div>
                                <div className="flex flex-wrap gap-1.5">
                                    {shieldResult.fixed_codes.map((code) => (
                                        <span
                                            key={code}
                                            className="rounded bg-emerald-100 px-2 py-0.5 font-mono text-[11px] font-semibold text-emerald-800"
                                        >
                                            ✓ {code}
                                        </span>
                                    ))}
                                </div>
                            </div>
                        )}

                        <div>
                            <div className="mb-1.5 text-xs font-semibold uppercase tracking-wide text-slate-700">
                                {liveProof
                                    ? "Live Observed Security Headers (Over the Wire)"
                                    : "Active Security Headers"}
                            </div>
                            <div className="space-y-1 rounded-lg border border-slate-200 bg-slate-900 p-3 font-mono text-[11px] text-emerald-300">
                                {Object.entries(displayedHeaders).map(([k, v]) => (
                                    <div key={k} className="break-all">
                                        <span className="text-slate-400">{k}:</span> {v}
                                    </div>
                                ))}
                            </div>
                        </div>

                        {shieldResult.remaining_findings.length > 0 && (
                            <div className="rounded-lg border border-amber-200 bg-amber-50 p-3.5">
                                <div className="text-xs font-semibold uppercase tracking-wide text-amber-900">
                                    Remaining Manual Registrar / TLS Items ({shieldResult.remaining_findings.length})
                                </div>
                                <ul className="mt-1.5 list-disc space-y-0.5 pl-5 text-xs text-amber-900">
                                    {shieldResult.remaining_findings.map((f) => (
                                        <li key={f.code}>
                                            <strong>{f.code}</strong>: {f.title}
                                        </li>
                                    ))}
                                </ul>
                            </div>
                        )}

                        {error && (
                            <div className="rounded-lg border border-red-200 bg-red-50 px-3.5 py-2.5 text-xs font-medium text-red-800">
                                {error}
                            </div>
                        )}

                        <div className="flex items-center justify-between gap-3 border-t border-slate-200 pt-4">
                            <button
                                type="button"
                                disabled={revoking || revoked}
                                onClick={handleRevoke}
                                className="rounded-lg border border-red-300 bg-red-50 px-4 py-2 text-xs font-semibold text-red-700 hover:bg-red-100 disabled:opacity-50"
                            >
                                {revoked
                                    ? "Shield Revoked"
                                    : revoking
                                      ? "Revoking..."
                                      : "Revoke Permission & Tear Down Shield"}
                            </button>
                            <button
                                type="button"
                                onClick={onClose}
                                className="rounded-lg bg-slate-900 px-5 py-2 text-sm font-semibold text-white hover:bg-slate-800"
                            >
                                Done
                            </button>
                        </div>
                    </div>
                </div>
            </div>
        );
    }

    return (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4">
            <div className="max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-xl bg-white p-6 shadow-xl">
                <div className="flex items-start justify-between gap-4 border-b border-slate-200 pb-4">
                    <div>
                        <span
                            className={`inline-block rounded px-2.5 py-0.5 text-xs font-semibold text-white ${
                                activeMode === "origin_agent" ? "bg-emerald-700" : "bg-blue-700"
                            }`}
                        >
                            {preflightLoading
                                ? "Checking Target Capabilities..."
                                : activeMode === "origin_agent"
                                  ? "Origin Agent Verified — Direct Server Fix"
                                  : "CyberGuard Edge Hardening Shield (IT Act Sec. 43 Compliant)"}
                        </span>
                        <h3 className="mt-1.5 text-lg font-bold text-slate-900">
                            {activeMode === "origin_agent"
                                ? `Authorize Direct Server Patch on ${scan.domain}`
                                : `Grant Permissions to Harden & Serve ${scan.domain}`}
                        </h3>
                        <p className="mt-0.5 text-xs text-slate-600">
                            {preflight?.message ||
                                "Review the lawful web-layer controls below and grant explicit authorization before CyberGuard applies fixes."}
                        </p>
                    </div>
                    <button
                        type="button"
                        onClick={onClose}
                        className="rounded-md px-2.5 py-1 text-sm font-semibold text-slate-500 hover:bg-slate-100"
                    >
                        Close
                    </button>
                </div>

                <div className="mt-3 flex items-center justify-between rounded-lg bg-slate-100 px-3 py-2 text-xs">
                    <span className="text-slate-700">
                        Remediation Mode:{" "}
                        <strong>
                            {activeMode === "origin_agent"
                                ? "Direct Origin Agent"
                                : "Lawful Edge Hardening Shield (No Origin Alteration)"}
                        </strong>
                        {!originAgentVerified && !preflightLoading ? (
                            <span className="ml-2 text-[11px] font-normal text-slate-500">
                                Origin Agent not detected on target — using zero-touch Edge Shield
                            </span>
                        ) : null}
                    </span>
                    <button
                        type="button"
                        disabled={!originAgentVerified}
                        title={
                            originAgentVerified
                                ? undefined
                                : "Origin Agent not detected on target — using zero-touch Edge Shield"
                        }
                        onClick={() =>
                            setMode((m) => (m === "origin_agent" ? "edge_shield" : "origin_agent"))
                        }
                        className="font-semibold text-blue-700 hover:underline disabled:cursor-not-allowed disabled:text-slate-400 disabled:no-underline"
                    >
                        Switch to {activeMode === "origin_agent" ? "Edge Shield" : "Origin Agent"}
                    </button>
                </div>

                <form onSubmit={handleApply} className="mt-4 space-y-5">
                    <div>
                        <div className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-700">
                            1. Permitted Lawful Web-Layer Fixes ({selectedPatches.length} selected)
                        </div>
                        <div className="space-y-2 rounded-lg border border-slate-200 bg-slate-50 p-3">
                            {AGENT_PATCH_CATALOG.map((item) => {
                                const detected = item.codes.some((c) => failedCodes.has(c));
                                return (
                                    <label
                                        key={item.id}
                                        className="flex cursor-pointer items-center justify-between gap-3 rounded-md bg-white px-3 py-2 text-sm shadow-2xs"
                                    >
                                        <span className="flex items-center gap-2.5">
                                            <input
                                                type="checkbox"
                                                checked={selectedPatches.includes(item.id)}
                                                onChange={() => togglePatch(item.id)}
                                                className="h-4 w-4 rounded border-slate-300"
                                            />
                                            <span className="text-slate-800">{item.label}</span>
                                        </span>
                                        {detected && (
                                            <span className="rounded bg-red-100 px-2 py-0.5 text-[11px] font-semibold text-red-700">
                                                Detected
                                            </span>
                                        )}
                                    </label>
                                );
                            })}
                        </div>
                    </div>

                    {manualOnlyFindings.length > 0 && (
                        <div className="rounded-lg border border-amber-200 bg-amber-50 p-3.5">
                            <div className="text-xs font-semibold uppercase tracking-wide text-amber-900">
                                2. Registrar / TLS Controls (Manual — Outside Automated Legal Scope)
                            </div>
                            <p className="mt-1 text-xs text-amber-800">
                                DNS records (SPF, DMARC, CAA) and origin TLS certificates belong to your domain registrar and cannot be altered automatically. Use the DNS patch tab after hardening:
                            </p>
                            <ul className="mt-2 list-disc space-y-0.5 pl-5 text-xs text-amber-900">
                                {manualOnlyFindings.map((f) => (
                                    <li key={f.code}>
                                        <strong>{f.code}</strong>: {f.title}
                                    </li>
                                ))}
                            </ul>
                        </div>
                    )}

                    <div className={`grid gap-3 ${activeMode === "origin_agent" ? "sm:grid-cols-2" : ""}`}>
                        {activeMode === "origin_agent" && (
                            <div>
                                <label className="block text-xs font-semibold text-slate-700">
                                    Scoped CyberGuard Agent Key
                                </label>
                                <input
                                    type="password"
                                    required
                                    value={agentKey}
                                    onChange={(e) => setAgentKey(e.target.value)}
                                    placeholder="Enter target agent secret key"
                                    className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900"
                                />
                            </div>
                        )}
                        <div>
                            <label className="block text-xs font-semibold text-slate-700">
                                Approving Operator (Audit Log)
                            </label>
                            <input
                                type="text"
                                value={approvedBy}
                                onChange={(e) => setApprovedBy(e.target.value)}
                                className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-xs text-slate-900"
                            />
                        </div>
                    </div>

                    <label className="flex cursor-pointer items-start gap-2.5 rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs text-slate-700">
                        <input
                            type="checkbox"
                            checked={approved}
                            onChange={(e) => setApproved(e.target.checked)}
                            className="mt-0.5 h-4 w-4 rounded border-slate-300"
                        />
                        <span>
                            {activeMode === "origin_agent" ? (
                                <>
                                    I am the authorized owner/administrator of{" "}
                                    <strong>{scan.domain}</strong> and grant explicit permission
                                    (IT Act Sec. 43) for CyberGuard to push the selected server
                                    patches via the authenticated Remediation Agent and run an
                                    immediate verification re-scan.
                                </>
                            ) : (
                                <>
                                    I am the authorized owner/administrator of{" "}
                                    <strong>{scan.domain}</strong> and grant explicit permission
                                    (IT Act Sec. 43) for CyberGuard to deploy a scoped Edge
                                    Hardening Shield proxy enforcing the selected web-layer fixes
                                    without modifying origin server files.
                                </>
                            )}
                        </span>
                    </label>

                    {error && (
                        <div className="rounded-lg border border-red-200 bg-red-50 px-3.5 py-2.5 text-xs font-medium text-red-800">
                            {error}
                        </div>
                    )}

                    <div className="flex items-center justify-end gap-3 border-t border-slate-200 pt-4">
                        <button
                            type="button"
                            onClick={onClose}
                            className="rounded-lg border border-slate-300 px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
                        >
                            Cancel
                        </button>
                        <button
                            type="submit"
                            disabled={
                                submitting ||
                                !approved ||
                                selectedPatches.length === 0 ||
                                (activeMode === "origin_agent" && !agentKey.trim())
                            }
                            className="rounded-lg bg-emerald-700 px-5 py-2 text-sm font-semibold text-white transition hover:bg-emerald-800 disabled:opacity-50"
                        >
                            {submitting
                                ? activeMode === "origin_agent"
                                    ? "Patching & Re-Scanning..."
                                    : "Deploying Fixed Website..."
                                : activeMode === "origin_agent"
                                  ? "Approve, Apply & Verify"
                                  : "Grant Permissions & Return Fixed Website"}
                        </button>
                    </div>
                </form>
            </div>
        </div>
    );
};
