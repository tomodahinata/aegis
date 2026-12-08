import { isAbsolute, relative, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import { fingerprintFinding, locationFingerprints } from '../fingerprint';
import { docsUrlFor, PROJECT_URL } from '../rule';
import { type CatalogRule, catalogRule, ruleNamespace } from '../rule-catalog';
import {
  type Finding,
  meetsThreshold,
  type ScanResult,
  type Severity,
  type SourceRange,
} from '../types';

/**
 * Options that turn on the code-scanning-grade output. Omit them entirely to get the legacy 0.3 document
 * byte-for-byte (library back-compat); the CLI always passes them.
 */
export interface SarifOptions {
  /**
   * Root the scan ran from. Adds `properties.aegisFingerprint` — the SAME class identity the baseline,
   * MCP and JSON output use — so a SARIF result can be matched to a baseline entry or an agent's finding.
   */
  readonly scanRoot?: string;
  /**
   * Repository root (the checkout). Result locations become `%SRCROOT%`-relative URIs so GitHub links
   * them to repository files. The run still records this root once, as the absolute `file://` URI of
   * `originalUriBaseIds['%SRCROOT%']`, so the document is not free of local paths.
   */
  readonly srcRoot?: string;
  /** Version reported as `tool.driver.version` / `semanticVersion` (the CLI passes its own). */
  readonly toolVersion?: string;
}

const SRCROOT = '%SRCROOT%';

function sarifLevel(severity: Severity): 'error' | 'warning' | 'note' {
  if (severity === 'BLOCKER' || severity === 'HIGH') {
    return 'error';
  }
  if (severity === 'MEDIUM') {
    return 'warning';
  }
  return 'note';
}

// GitHub code-scanning sorts by this numeric (CVSS-like) score.
function securitySeverity(severity: Severity): string {
  switch (severity) {
    case 'BLOCKER':
      return '9.5';
    case 'HIGH':
      return '8.0';
    case 'MEDIUM':
      return '5.0';
    case 'LOW':
      return '3.0';
    default:
      return '1.0';
  }
}

// Legacy (0.3) result identity. Kept only for the no-options path; it embeds the absolute file path.
function legacyFingerprint(finding: Finding): string {
  return `${finding.ruleId}::${finding.file}::${finding.evidence ?? finding.range.startLine}`;
}

function toRegion(range: SourceRange) {
  return {
    startLine: range.startLine,
    startColumn: range.startColumn,
    endLine: range.endLine,
    endColumn: range.endColumn,
  };
}

/** A SARIF artifactLocation. */
type ArtifactLocation = { readonly uri: string; readonly uriBaseId?: string };

/**
 * Where a finding lives, as a SARIF artifact location. Dynamic findings keep their URL; files under
 * `srcRoot` become `%SRCROOT%`-relative POSIX URIs (each segment percent-encoded); anything outside the
 * checkout gets an absolute `file://` URI rather than a misleading `../` path.
 */
function locate(finding: Finding, srcRoot: string | undefined): ArtifactLocation {
  if (finding.target !== undefined || srcRoot === undefined) {
    return { uri: finding.file };
  }
  const rel = relative(srcRoot, finding.file);
  if (rel === '' || rel === '..' || rel.startsWith(`..${sep}`) || isAbsolute(rel)) {
    return { uri: pathToFileURL(finding.file).href };
  }
  return { uri: rel.split(sep).map(encodeURIComponent).join('/'), uriBaseId: SRCROOT };
}

// A taint finding's source→sink path, as SARIF's first-class dataflow. GitHub code-scanning renders
// each step as a clickable location, so a reviewer follows the actual flow rather than a bare line.
function codeFlowsFor(finding: Finding, artifactLocation: ArtifactLocation) {
  if (!finding.trace?.length) {
    return undefined;
  }
  return [
    {
      threadFlows: [
        {
          locations: finding.trace.map((stepItem) => ({
            location: {
              physicalLocation: {
                artifactLocation,
                region: toRegion(stepItem.range),
              },
              message: { text: stepItem.label },
            },
          })),
        },
      ],
    },
  ];
}

/** `file://` URI of a directory, always slash-terminated so relative references resolve INSIDE it. */
function directoryUri(dir: string): string {
  const href = pathToFileURL(dir).href;
  return href.endsWith('/') ? href : `${href}/`;
}

function legacyRules(findings: readonly Finding[]) {
  const representativeByRule = new Map<string, Finding>();
  for (const finding of findings) {
    if (!representativeByRule.has(finding.ruleId)) {
      representativeByRule.set(finding.ruleId, finding);
    }
  }
  return [...representativeByRule.values()].map((finding) => ({
    id: finding.ruleId,
    name: finding.ruleId,
    shortDescription: { text: finding.ruleId },
    helpUri: finding.docsUrl,
    properties: { 'security-severity': securitySeverity(finding.severity) },
  }));
}

function moreSevere(a: Severity, b: Severity): Severity {
  return meetsThreshold(a, b) ? a : b;
}

function helpMarkdown(title: string, severity: Severity, owasp: string | undefined, url: string) {
  const lines = [`**${title}**`, '', `- Default severity: ${severity}`];
  if (owasp !== undefined) {
    lines.push(`- OWASP: ${owasp}`);
  }
  lines.push(`- Documentation: [${url}](${url})`);
  return lines.join('\n');
}

/**
 * Rule descriptors from the catalog. GitHub applies `security-severity` per RULE (not per result), so it
 * takes the most severe of the rule's default and every finding actually reported under it: deterministic
 * (independent of finding order) and never under-classifies a finding whose severity was raised.
 */
function catalogRules(findings: readonly Finding[]) {
  const observed = new Map<string, { severity: Severity; sample: Finding }>();
  for (const finding of findings) {
    const seen = observed.get(finding.ruleId);
    observed.set(finding.ruleId, {
      severity: seen === undefined ? finding.severity : moreSevere(seen.severity, finding.severity),
      sample: seen?.sample ?? finding,
    });
  }
  return [...observed].map(([id, { severity: worst, sample }]) => {
    const known: CatalogRule | undefined = catalogRule(id);
    const title = known?.title ?? id;
    const owasp = known?.owasp ?? sample.owasp;
    const defaultSeverity = known?.severity ?? worst;
    const helpUri = known !== undefined ? docsUrlFor(id) : sample.docsUrl;
    const fullDescription = owasp !== undefined ? `${title} (${owasp}).` : `${title}.`;
    return {
      id,
      name: id,
      shortDescription: { text: title },
      fullDescription: { text: fullDescription },
      help: {
        text: `${fullDescription} Default severity: ${defaultSeverity}. Documentation: ${helpUri}`,
        markdown: helpMarkdown(title, defaultSeverity, owasp, helpUri),
      },
      helpUri,
      defaultConfiguration: { level: sarifLevel(defaultSeverity) },
      properties: {
        // GitHub only applies `security-severity` to rules tagged `security`.
        tags: ['security', ruleNamespace(id)],
        'security-severity': securitySeverity(moreSevere(defaultSeverity, worst)),
      },
    };
  });
}

function resultProperties(finding: Finding, options: SarifOptions | undefined) {
  return {
    confidence: finding.confidence,
    ...(finding.owasp !== undefined ? { owasp: finding.owasp } : {}),
    ...(finding.target !== undefined
      ? { target: { method: finding.target.method, path: finding.target.path } }
      : {}),
    // Advisory only (a starting point, not a machine-applied edit) — surfaced as properties so GitHub
    // code-scanning shows the "why" + corrected policy without implying an auto-fix.
    ...(finding.explanation !== undefined
      ? {
          gapKind: finding.explanation.kind,
          ...(finding.explanation.suggestedFix !== undefined
            ? { suggestedFix: finding.explanation.suggestedFix }
            : {}),
        }
      : {}),
    ...(options !== undefined ? { remediation: finding.remediation } : {}),
    ...(options?.scanRoot !== undefined
      ? { aegisFingerprint: fingerprintFinding(finding, options.scanRoot) }
      : {}),
  };
}

/**
 * `v2` is the result's `aegisFingerprint/v2`, computed over the whole run (`locationFingerprints`) so no
 * two results share it; undefined on the legacy no-options path, which keeps the 0.3 key.
 */
function toResult(finding: Finding, options: SarifOptions | undefined, v2: string | undefined) {
  const artifactLocation = locate(finding, options?.srcRoot);
  const codeFlows = codeFlowsFor(finding, artifactLocation);
  // A dynamic (DAST) finding is located at a URL, not a source line — emit the URI without a region.
  const physicalLocation =
    finding.target !== undefined
      ? { artifactLocation }
      : { artifactLocation, region: toRegion(finding.range) };
  const partialFingerprints =
    v2 === undefined
      ? { aegisFingerprint: legacyFingerprint(finding) }
      : { 'aegisFingerprint/v2': v2 };
  return {
    ruleId: finding.ruleId,
    level: sarifLevel(finding.severity),
    message: { text: finding.message },
    locations: [{ physicalLocation }],
    partialFingerprints,
    properties: resultProperties(finding, options),
    ...(codeFlows !== undefined ? { codeFlows } : {}),
  };
}

/**
 * Render a SARIF 2.1.0 document for GitHub code-scanning. With `options` (what the CLI passes) the
 * document carries repo-relative locations, rule help and tags, and the tool version; without, it is the
 * legacy 0.3 output unchanged.
 */
export function toSarif(result: ScanResult, options?: SarifOptions): string {
  const rules =
    options === undefined ? legacyRules(result.findings) : catalogRules(result.findings);
  const version = options?.toolVersion;
  const driver = {
    name: 'aegis',
    informationUri: PROJECT_URL,
    ...(version !== undefined ? { version, semanticVersion: version } : {}),
    rules,
  };
  const srcRoot = options?.srcRoot;
  const v2 =
    options === undefined
      ? undefined
      : locationFingerprints(result.findings, options.srcRoot ?? options.scanRoot);
  const document = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: { driver },
        // Relative URIs are only well-defined with their base declared (SARIF §3.14.14). The trailing
        // slash makes the base a directory, so `%SRCROOT%` + `src/a.ts` resolves inside it.
        ...(srcRoot !== undefined
          ? { originalUriBaseIds: { [SRCROOT]: { uri: directoryUri(srcRoot) } } }
          : {}),
        results: result.findings.map((finding, i) => toResult(finding, options, v2?.[i])),
      },
    ],
  };
  return JSON.stringify(document, null, 2);
}
