import { useCallback, useEffect, useState } from "react";

import { api, type EvidenceExportDTO, type VerifyExportResponseDTO } from "../api/client";
import { OriginBadge, StatePanel } from "../components/Badges";

function formatUtc(raw: string | null | undefined): string {
  if (!raw) return "—";
  return raw.replace("T", " ").slice(0, 19);
}

function integrityBadge(state: string): string {
  if (state === "VERIFIED") return "bs-badge bs-badge-live";
  if (state === "FAILED") return "bs-badge bs-badge-critical";
  return "bs-badge bs-badge-medium";
}

export function EvidenceView({ refreshSignal }: { refreshSignal: number }) {
  const [exportsList, setExportsList] = useState<EvidenceExportDTO[] | null>(null);
  const [lastVerification, setLastVerification] = useState<VerifyExportResponseDTO | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const load = useCallback(() => {
    void api
      .getEvidenceExports()
      .then((res) => {
        setExportsList(res);
        setError(null);
      })
      .catch((err: Error) => setError(err.message));
  }, []);

  useEffect(() => {
    load();
  }, [load, refreshSignal]);

  const handleVerify = async (exp: EvidenceExportDTO) => {
    setBusyId(exp.export_id);
    setError(null);
    try {
      const res = await api.verifyEvidenceExport(exp.export_id);
      setLastVerification(res);
      load();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusyId(null);
    }
  };

  return (
    <>
      <div className="bs-page-header">
        <div>
          <h1 className="bs-page-title">Evidence (Tamper-Evident Bundles)</h1>
          <p className="bs-page-sub">
            Portable SHA-256 tamper-evident forensic bundles with hash-chained audit verification
            (not an asymmetric digital signature or courtroom-grade non-repudiation claim)
          </p>
        </div>
      </div>

      {error ? <StatePanel kind="error" title="Evidence error" detail={error} /> : null}

      {lastVerification ? (
        <div
          className={
            lastVerification.verification.integrity_state === "VERIFIED"
              ? "bs-alert"
              : "bs-alert bs-alert-error"
          }
        >
          <strong>
            TAMPER-EVIDENT EVIDENCE BUNDLE: {lastVerification.verification.integrity_state}
          </strong>{" "}
          — {lastVerification.verification.artifacts_checked} artifacts checked,{" "}
          {lastVerification.verification.chain_records_checked} chain records checked.
          {lastVerification.verification.errors.length > 0 ? (
            <ul className="bs-mono" style={{ fontSize: 11, margin: "6px 0 0", paddingLeft: 18 }}>
              {lastVerification.verification.errors.map((errMsg, i) => (
                <li key={i}>{errMsg}</li>
              ))}
            </ul>
          ) : null}
        </div>
      ) : null}

      {!exportsList ? (
        <StatePanel
          kind="loading"
          title="Loading exported bundles…"
          detail="Reading evidence export metadata."
        />
      ) : exportsList.length === 0 ? (
        <StatePanel
          title="No evidence bundles exported yet"
          detail="Open an incident under Incidents and click Export Tamper-Evident Bundle."
        />
      ) : (
        <div className="bs-card bs-table-wrap">
          <table className="bs-table">
            <thead>
              <tr>
                <th>Incident</th>
                <th>Origin</th>
                <th>Bundle Version</th>
                <th>Artifacts</th>
                <th>Integrity State</th>
                <th>Created (UTC)</th>
                <th>Verified (UTC)</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {exportsList.map((exp) => (
                <tr key={exp.export_id}>
                  <td className="bs-mono">
                    <div>{exp.incident_id}</div>
                    <div className="bs-muted" style={{ fontSize: 10 }}>
                      {exp.export_id} · manifest={exp.manifest_sha256.slice(0, 12)}…
                    </div>
                  </td>
                  <td>
                    <OriginBadge origin={exp.origin_mode} />
                  </td>
                  <td className="bs-mono">{exp.bundle_schema_version}</td>
                  <td className="bs-mono">{exp.artifact_count}</td>
                  <td>
                    <span className={integrityBadge(exp.integrity_state)}>
                      {exp.integrity_state}
                    </span>
                  </td>
                  <td className="bs-mono" style={{ whiteSpace: "nowrap" }}>
                    {formatUtc(exp.created_utc)}
                  </td>
                  <td className="bs-mono" style={{ whiteSpace: "nowrap" }}>
                    {formatUtc(exp.verified_utc)}
                  </td>
                  <td>
                    <button
                      type="button"
                      className="bs-btn bs-btn-sm"
                      disabled={busyId === exp.export_id}
                      onClick={() => void handleVerify(exp)}
                    >
                      {busyId === exp.export_id ? "Verifying…" : "VERIFY"}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
