// Antworten der API (siehe app/certpilot/api/serialize.py).

export interface SetupStatus {
  version: string
  has_users: boolean
}

export type Role = "admin" | "operator" | "viewer"

export interface Me {
  username: string
  display_name: string
  email: string
  role: Role
  role_label: string
  two_factor: boolean
  two_factor_required: boolean
  last_login_at: string | null
}

export type LoginResult = Me | { two_factor: true; challenge: string }

export interface TwoFactorState {
  enabled: boolean
  required: boolean
  recovery_left: number
  enabled_at: string | null
}

export interface TwoFactorSetup {
  secret: string
  uri: string
  qr_svg: string
}

export interface UserRow {
  id: number
  username: string
  display_name: string
  email: string
  role: Role
  role_label: string
  active: boolean
  two_factor: boolean
  two_factor_required: boolean
  locked: boolean
  last_login_at: string | null
  created_at: string | null
}

export interface UsersResponse {
  users: UserRow[]
  roles: Option[]
}

export interface Option {
  value: string | number
  label: string
}

/** Formularfeld, beschrieben vom Modul (api/fields.py). */
export interface FieldSpec {
  name: string
  label: string
  help: string
  input: "text" | "password" | "number" | "checkbox" | "select" | "textarea"
  required: boolean
  value: unknown
  secret: boolean
  has_stored_secret: boolean
  placeholder: string
  /** Nur Administratoren dürfen den Wert ändern (eigene Befehle auf Zielservern). */
  admin_only: boolean
  options: { value: string; label: string }[]
}

export type ModuleKind = "dns" | "target"

export interface ModuleInfo {
  id: string
  kind: ModuleKind
  name: string
  description: string
  version: string
  docs: string
  uses_ssh: boolean
  supports_dry_run?: boolean
  supports_rollback?: boolean
  supports_cleanup?: boolean
  fields?: FieldSpec[]
  assignment_fields?: FieldSpec[]
}

export interface FormatInfo {
  id: string
  name: string
  description: string
  options: Record<string, string>
}

export interface ModulesResponse {
  dns: ModuleInfo[]
  target: ModuleInfo[]
  errors: { kind: ModuleKind; folder: string; message: string }[]
  formats: FormatInfo[]
}

export interface SshKey {
  line: string
  fingerprint: string
}

export interface InstanceSummary {
  id: number
  kind: ModuleKind
  name: string
  module_id: string
  module_name: string | null
  module_missing: boolean
  updated_at: string | null
  assignment_count?: number
}

export interface InstanceDetail extends InstanceSummary {
  module: ModuleInfo
  fields: FieldSpec[]
  ssh_key: SshKey | null
  assignments: AssignmentSummary[] | null
}

export interface TestResult {
  ok: boolean
  message: string
  details: string[]
}

export interface Version {
  id: number
  created_at: string
  origin: "acme-staging" | "acme-production" | "import"
  names: string[]
  serial: string
  issuer: string
  not_before: string
  not_after: string
  fingerprint_sha256: string
  days_left: number | null
}

export interface CertificateSummary {
  id: number
  name: string
  source: "acme" | "import"
  domains: string[]
  key_type: string
  auto_renew: boolean
  dns_instance_id: number | null
  dns_instance_name: string | null
  folder: string
  last_attempt_at: string | null
  last_error: string | null
  running: boolean
  renewal_reason: string | null
  current: Version | null
  assignment_count: number
}

export type NotifyChoice = "default" | "on" | "off"

export interface CertificateNotify {
  failure: NotifyChoice
  success: NotifyChoice
  expiry: NotifyChoice
  recipients: string
}

export interface CertificateDetail extends CertificateSummary {
  versions: Version[]
  assignments: AssignmentSummary[]
  notify: CertificateNotify
  notify_defaults: { enabled: boolean; failure: boolean; success: boolean; expiry: boolean; recipients: string }
}

export interface CertificateOptions {
  key_types: Option[]
  dns_instances: Option[]
  acme_server: "staging" | "production"
  acme_email: string
  renew_days_before: number
}

export interface AssignmentSummary {
  id: number
  label: string
  display_name: string
  certificate_id: number
  certificate_name: string
  target_id: number
  target_name: string
  target_module_id: string
  auto_deploy: boolean
  deployed_version_id: number | null
  up_to_date: boolean
  last_attempt_at: string | null
  last_success: boolean | null
  last_message: string | null
  running: boolean
  can_cleanup: boolean
  check_at: string | null
  check_ok: boolean | null
  check_message: string | null
}

/** Antwort beim Löschen: was auf den Zielen entfernt wurde. */
export interface RemovalReport {
  message: string
  details: string[]
}

export interface Deployment {
  id: number
  version_id: number | null
  started_at: string
  finished_at: string | null
  dry_run: boolean
  success: boolean
  rolled_back: boolean
  username: string | null
  reason: string
  message: string
  steps: string[]
}

export interface AssignmentDetail extends AssignmentSummary {
  check_steps: string[]
  module: ModuleInfo
  fields: FieldSpec[]
  history: Deployment[]
  has_version: boolean
}

export interface Check {
  name: string
  ok: boolean
  detail: string
}

export interface Overview {
  checks: Check[]
  all_ok: boolean
  steps: { done: boolean; href: string; title: string; text: string }[]
  certificates: CertificateSummary[]
  acme_server: "staging" | "production"
  renew_days_before: number
  assignments: { total: number; failed: number; outdated: number }
}

export interface EventEntry {
  id: number
  created_at: string
  category: string
  action: string
  success: boolean
  username: string | null
  message: string
}

export interface MailSettingsResponse {
  fields: FieldSpec[]
}

export interface SettingsResponse {
  fields: FieldSpec[]
  ssh_key: SshKey
  changed?: string[]
}

export interface SystemInfo {
  version: string
  database: string
  modules: number
  formats: number
}

export interface DocPage {
  path: string
  title: string
  html: string
}

export interface BackupFile {
  name: string
  size: number
  created_at: string
  automatic: boolean
}

export interface BackupsResponse {
  folder: { ok: boolean; detail: string }
  daily: boolean
  keep: number
  files: BackupFile[]
}
