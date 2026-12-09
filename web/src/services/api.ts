/**
 * PipelineGuard AI - API Service
 * Connects web frontend to real FastAPI backend.
 */

const API_BASE = '/api';

export interface Finding {
  rule_id: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
  category: string;
  module: string;
  file: string;
  line: number;
  match: string;
  description: string;
  remediation: string;
  confidence: string;
  cve?: string;
  fixed_version?: string;
  fingerprint: string;
  suppressed?: boolean;
  suppression_reason?: string;
  evidence?: string;
}

export interface ScanReport {
  scan_id: string;
  timestamp: string;
  repo_root: string;
  scan_type: string;
  total_findings: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  risk_score: number;
  security_grade: string;
  blocked: boolean;
  blocking_reasons: string[];
  findings: Finding[];
  files_scanned: number;
  dependencies_analyzed: number;
  workflows_analyzed: number;
  scan_duration_ms: number;
  summary: string;
}

export interface DashboardStats {
  overview: {
    total_scans: number;
    blocked_scans: number;
    allowed_scans: number;
    block_rate_percent: number;
    connected_repositories: number;
    active_suppressions: number;
    average_risk_score: number;
  };
  findings_by_severity: {
    CRITICAL: number;
    HIGH: number;
    MEDIUM: number;
    LOW: number;
    TOTAL: number;
  };
  latest_scan?: {
    id: string;
    timestamp: string;
    risk_score: number;
    security_grade: string;
    blocked: boolean;
    total_findings: number;
  };
}

export async function fetchDashboardStats(): Promise<DashboardStats> {
  const res = await fetch(`${API_BASE}/stats`);
  if (!res.ok) throw new Error('Failed to load stats');
  return res.json();
}

export async function fetchLatestScan(): Promise<ScanReport> {
  const res = await fetch(`${API_BASE}/scans/latest`);
  if (!res.ok) throw new Error('Failed to load latest scan');
  return res.json();
}

export async function fetchScanHistory(): Promise<any[]> {
  const res = await fetch(`${API_BASE}/scans?limit=20`);
  if (!res.ok) throw new Error('Failed to load scan history');
  return res.json();
}

export async function scanGitHubUrl(url: string, branch?: string, token?: string): Promise<ScanReport> {
  const res = await fetch(`${API_BASE}/scans/url`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url, branch, token }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: 'Failed to scan repository' }));
    throw new Error(err.detail || 'Scan failed');
  }
  return res.json();
}

export async function triggerLocalScan(): Promise<ScanReport> {
  const res = await fetch(`${API_BASE}/scans/local`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ scan_type: 'all' }),
  });
  if (!res.ok) throw new Error('Failed to run local scan');
  return res.json();
}

export async function fetchRepositories(): Promise<any[]> {
  const res = await fetch(`${API_BASE}/repos`);
  if (!res.ok) throw new Error('Failed to load repositories');
  return res.json();
}

export async function fetchSuppressions(): Promise<any[]> {
  const res = await fetch(`${API_BASE}/alerts/suppressions`);
  if (!res.ok) throw new Error('Failed to load suppressions');
  return res.json();
}

export async function createSuppression(fingerprint: string, rule_id: string, file: string, justification: string): Promise<any> {
  const res = await fetch(`${API_BASE}/alerts/suppressions`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ fingerprint, rule_id, file, justification }),
  });
  if (!res.ok) throw new Error('Failed to suppress alert');
  return res.json();
}

export interface TerminalOutput {
  command: string;
  stdout: string;
  stderr: string;
  returncode: number;
  duration_ms: number;
  cwd: string;
}

export async function executeTerminalCommand(command: string, repo_path?: string): Promise<TerminalOutput> {
  const token = localStorage.getItem('pipelineguard_token');
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (token) headers['Authorization'] = `Bearer ${token}`;

  const res = await fetch(`${API_BASE}/terminal/exec`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ command, repo_path }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: 'Execution error' }));
    throw new Error(err.detail || 'Execution failed');
  }
  return res.json();
}

export async function loginUser(email: string, password: string): Promise<any> {
  const res = await fetch(`${API_BASE}/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: 'Invalid credentials' }));
    throw new Error(err.detail || 'Login failed');
  }
  const data = await res.json();
  if (data.access_token) {
    localStorage.setItem('pipelineguard_token', data.access_token);
    localStorage.setItem('pipelineguard_user', JSON.stringify(data.user));
  }
  return data;
}

export async function registerUser(username: string, email: string, password: string, organization_name: string = "SecOps Team"): Promise<any> {
  const res = await fetch(`${API_BASE}/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, email, password, organization_name }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: 'Registration error' }));
    throw new Error(err.detail || 'Registration failed');
  }
  const data = await res.json();
  if (data.access_token) {
    localStorage.setItem('pipelineguard_token', data.access_token);
    localStorage.setItem('pipelineguard_user', JSON.stringify(data.user));
  }
  return data;
}

export function getStoredUser(): any | null {
  const raw = localStorage.getItem('pipelineguard_user');
  if (!raw) return null;
  try { return JSON.parse(raw); } catch { return null; }
}

export function logoutUser(): void {
  localStorage.removeItem('pipelineguard_token');
  localStorage.removeItem('pipelineguard_user');
}
