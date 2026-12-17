/**
 * Deterministic EU Cyber Resilience Act (Regulation (EU) 2024/2847)
 * CycloneDX/SPDX SBOM Compliance & Art. 14 ENISA SRP Timeline Auditor.
 */

const SECRET_GUARD_RX = /\b(?:sk-ant-|sk-proj-|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b/;

const PRODUCT_CLASS_MAP = {
  default: {
    annex: 'Standard Product with Digital Elements',
    assessmentRoute: 'Internal Control Self-Assessment (Module A) permitted',
  },
  important_class_i: {
    annex: 'Annex III Important Class I',
    assessmentRoute: 'Apply Harmonised Standards / EU Common Specifications OR third-party assessment',
  },
  important_class_ii: {
    annex: 'Annex III Important Class II',
    assessmentRoute: 'Mandatory third-party conformity assessment (Module B+C / Module H)',
  },
  critical: {
    annex: 'Annex IV Critical Product',
    assessmentRoute: 'Mandatory EUCC Cybersecurity Certification or Notified Body Module H',
  },
};

export function auditSbomForCra(sbomRaw) {
  const rawStr = typeof sbomRaw === 'string' ? sbomRaw.trim() : JSON.stringify(sbomRaw || '');
  if (!rawStr) {
    throw new Error('Provide non-empty sbomJson (CycloneDX, SPDX, or package.json JSON).');
  }
  if (SECRET_GUARD_RX.test(rawStr)) {
    throw new Error('REJECTED_SECRET_DETECTED: Strip live API/Git tokens before auditing SBOM JSON.');
  }

  const doc = typeof sbomRaw === 'string' ? JSON.parse(rawStr) : sbomRaw;
  const findings = [];
  let sbomFormat = 'UNKNOWN';
  let components = [];
  let hasSupplierMeta = false;
  let hasTimestamp = false;

  if (doc?.bomFormat === 'CycloneDX') {
    sbomFormat = `CycloneDX ${doc.specVersion || 'unknown'}`;
    components = Array.isArray(doc.components) ? doc.components : [];
    hasTimestamp = Boolean(doc.metadata?.timestamp);
    hasSupplierMeta = Boolean(doc.metadata?.manufacture || doc.metadata?.supplier || doc.metadata?.authors?.length);
    if (!hasTimestamp) {
      findings.push({ severity: 'WARN', code: 'CRA_MISSING_SBOM_TIMESTAMP', detail: 'CycloneDX metadata.timestamp is missing for 10-year archive traceability.' });
    }
  } else if (doc?.spdxVersion) {
    sbomFormat = `SPDX ${doc.spdxVersion}`;
    components = Array.isArray(doc.packages) ? doc.packages : [];
    hasTimestamp = Boolean(doc.creationInfo?.created);
    hasSupplierMeta = Boolean(doc.creationInfo?.creators?.length);
  } else if (doc?.dependencies || doc?.devDependencies) {
    sbomFormat = 'package.json (non-compliant raw manifest)';
    const deps = { ...(doc.dependencies || {}), ...(doc.devDependencies || {}) };
    components = Object.entries(deps).map(([name, version]) => ({ name, version }));
    findings.push({
      severity: 'HIGH',
      code: 'CRA_NOT_MACHINE_READABLE_SBOM',
      detail: 'Raw package.json is NOT a compliant CRA Annex I machine-readable SBOM; convert to CycloneDX >= 1.4 or SPDX >= 2.2 JSON.',
    });
  } else {
    throw new Error('Unrecognized JSON format. Expecting CycloneDX (bomFormat), SPDX (spdxVersion), or package.json.');
  }

  if (!hasSupplierMeta) {
    findings.push({
      severity: 'HIGH',
      code: 'CRA_MISSING_MANUFACTURER_SUPPLIER',
      detail: 'SBOM metadata lacks manufacturer/supplier identity required for EU CRA technical documentation.',
    });
  }

  let missingPurlCount = 0;
  let missingVersionCount = 0;
  let missingHashOrLicCount = 0;

  for (const c of components) {
    const cName = c.name || c.SPDXID || 'unnamed-component';
    const ver = c.version || c.versionInfo;
    const hasPurl =
      Boolean(c.purl) ||
      (Array.isArray(c.externalRefs) && c.externalRefs.some((r) => r.referenceType === 'purl'));
    const hasHash = Boolean((Array.isArray(c.hashes) && c.hashes.length > 0) || (Array.isArray(c.checksums) && c.checksums.length > 0));
    const hasLic = Boolean((Array.isArray(c.licenses) && c.licenses.length > 0) || c.licenseConcluded || c.licenseDeclared);

    if (!ver) missingVersionCount += 1;
    if (!hasPurl) missingPurlCount += 1;
    if (!hasHash && !hasLic) missingHashOrLicCount += 1;
  }

  if (missingVersionCount > 0) {
    findings.push({ severity: 'HIGH', code: 'CRA_MISSING_COMPONENT_VERSION', detail: `${missingVersionCount} component(s) lack explicit version identifiers.` });
  }
  if (missingPurlCount > 0) {
    findings.push({ severity: 'HIGH', code: 'CRA_MISSING_PURL', detail: `${missingPurlCount} component(s) lack Package URL (purl) needed for automated CVE correlation.` });
  }
  if (missingHashOrLicCount > 0) {
    findings.push({ severity: 'WARN', code: 'CRA_MISSING_HASH_OR_LICENSE', detail: `${missingHashOrLicCount} component(s) lack integrity hashes or license assertions.` });
  }

  const penalty =
    findings.filter((f) => f.severity === 'CRITICAL').length * 30 +
    findings.filter((f) => f.severity === 'HIGH').length * 20 +
    findings.filter((f) => f.severity === 'WARN').length * 10;
  const craReadinessScore = Math.max(0, 100 - penalty);

  return {
    sbomFormat,
    componentsChecked: components.length,
    missingPurlCount,
    missingVersionCount,
    missingHashOrLicCount,
    craReadinessScore,
    findings,
  };
}

export function buildEnisa24hDossier(incidentPayload = {}, referenceDate = '2026-12-17') {
  const clsKey = String(incidentPayload.productClass || 'default').toLowerCase();
  const classSpec = PRODUCT_CLASS_MAP[clsKey] || PRODUCT_CLASS_MAP.default;
  const discoveredMs = Date.parse(incidentPayload.discoveredAtIso || `${referenceDate}T09:00:00Z`);
  if (!Number.isFinite(discoveredMs)) {
    throw new Error('Invalid discoveredAtIso timestamp.');
  }

  const addHours = (h) => new Date(discoveredMs + h * 3600 * 1000).toISOString();
  const activelyExploited = incidentPayload.activelyExploited !== false;

  const enisaDeadlines = {
    discoveredAtUtc: new Date(discoveredMs).toISOString(),
    stage1EarlyWarning24h: addHours(24),
    stage2Notification72h: addHours(72),
    stage3FinalReport: activelyExploited ? addHours(14 * 24) : addHours(30 * 24),
    stage3RuleBasis: activelyExploited ? 'CRA Art. 14(2)(c) - 14 days after corrective/mitigating measure' : 'CRA Art. 14(4)(c) - 1 month for severe incident',
  };

  return {
    regulation: 'Regulation (EU) 2024/2847 (Cyber Resilience Act)',
    art14EnforceableSince: '2026-09-11',
    fullAnnexIAndSbomDeadline: '2027-12-11',
    maxStatutoryPenaltyNote: 'Up to EUR 15,000,000 or 2.5% total worldwide annual turnover (whichever higher)',
    productClass: clsKey,
    conformityAssessment: classSpec,
    enisaDeadlines,
    srpSubmissionDraft: {
      cveOrAdvisoryId: String(incidentPayload.cveId || 'PENDING-ASSIGNMENT'),
      affectedProductSummary: String(incidentPayload.summary || 'Specify affected product line, firmware/software versions, and active mitigation status.'),
      mandatoryActions: [
        'Submit Early Warning to ENISA Single Reporting Platform (SRP) within 24 hours (note Member State CSIRT cascade).',
        'Deliver technical vulnerability & mitigation assessment within 72 hours.',
        'Notify impacted EU users/customers without undue delay alongside remediation guidance.',
        'Archive SBOM snapshot + corrective patch evidence for minimum 10 years.',
      ],
    },
  };
}

export async function executeCraAudit(payload = {}, { mode = 'batch_all', ppeBilling = null } = {}) {
  const findings = [];
  let sbomRes = null;
  let dossierRes = null;

  try {
    if (mode === 'batch_all' || mode === 'sbom-cra-audit') {
      if (ppeBilling) {
        const ch = await ppeBilling.charge('sbom-cra-audit', 1);
        if (ch.eventChargeLimitReached) {
          return { mode, verdict: 'HALTED_BY_CHARGE_LIMIT', findings: [] };
        }
      }
      if (payload.sbomJson) {
        sbomRes = auditSbomForCra(payload.sbomJson);
        findings.push(...sbomRes.findings);
      }
    }

    if (mode === 'batch_all' || mode === 'enisa-24h-dossier') {
      let goDossier = true;
      if (ppeBilling) {
        const ch = await ppeBilling.charge('enisa-24h-dossier', 1);
        if (ch.eventChargeLimitReached) goDossier = false;
      }
      if (goDossier) {
        dossierRes = buildEnisa24hDossier(payload.incidentPayload || {}, payload.craReferenceDate || '2026-12-17');
      }
    }
  } catch (err) {
    return {
      mode,
      verdict: 'BLOCK',
      sbomFormat: 'ERROR',
      componentsChecked: 0,
      craReadinessScore: 0,
      findings: [{ severity: 'CRITICAL', code: 'CRA_INPUT_ERROR', detail: err instanceof Error ? err.message : String(err) }],
      complianceNotice: 'Deterministic SBOM & deadline tool only; does not replace EU Notified Body certification or legal counsel.',
    };
  }

  const hasHigh = findings.some((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH');
  const verdict = hasHigh ? 'BLOCK' : findings.length > 0 ? 'WARN' : 'PASS';

  return {
    mode,
    verdict,
    sbomFormat: sbomRes ? sbomRes.sbomFormat : 'NOT_SUPPLIED',
    componentsChecked: sbomRes ? sbomRes.componentsChecked : 0,
    craReadinessScore: sbomRes ? sbomRes.craReadinessScore : 100,
    ...(dossierRes ? { enisaDeadlines: dossierRes.enisaDeadlines, conformityAssessment: dossierRes.conformityAssessment, srpSubmissionDraft: dossierRes.srpSubmissionDraft } : {}),
    findings,
    complianceNotice: 'Deterministic SBOM & ENISA SRP deadline helper only; does not replace EU Notified Body certification or legal counsel.',
    upgradeNote: 'Export full ENISA PDF dossiers & Annex I checklists via $79 Offline Kit at https://tryouraitools.com/kit/',
  };
}
