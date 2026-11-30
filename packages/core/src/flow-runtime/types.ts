export type FlowRuntimeComponent =
  | 'interaction_context'
  | 'session_check'
  | 'registration_method_selector'
  | 'authentication_method_selector'
  | 'email_verification'
  | 'screen'
  | 'consent_policy'
  | 'account_action'
  | 'completion'
  | 'condition'
  | 'credential_claims'
  | 'credential_offer'
  | 'credential_presentation'
  | 'verified_attribute'
  | `custom:${string}`;

export interface FlowRuntimeStep {
  id: string;
  source_node_id: string;
  component: FlowRuntimeComponent;
  render: boolean;
  capability_ids?: string[];
  bindings?: Record<string, unknown>;
  content?: Record<string, unknown> & { consent_policy?: FlowRuntimeConsentPolicyContent };
  config?: Record<string, unknown> & {
    screen?: FlowRuntimeScreen | null;
    output_handles?: string[];
  };
}

export interface FlowRuntimeConsentPolicyOption {
  id: string;
  value: string;
  label: string;
  description: string;
}

export interface FlowRuntimeConsentPolicyItem {
  statement_id: string;
  slug: string;
  category: string;
  title: string;
  description: string;
  document_url: string | null;
  inline_content: string | null;
  version: string;
  version_id: string;
  is_required: boolean;
  content_mode?: 'display_only' | 'checkbox' | 'radio';
  options?: FlowRuntimeConsentPolicyOption[];
  attribute_value_display?: 'names' | 'masked_values' | 'full_values' | null;
  checkbox_mode: 'none' | 'required' | 'optional';
  checkbox_default_checked: boolean;
  display_order: number;
}

export interface FlowRuntimeConsentPolicyContent {
  id: string;
  display_name: string;
  description: string | null;
  language: string;
  default_language: string;
  items: FlowRuntimeConsentPolicyItem[];
}

export interface FlowRuntimeContract {
  flow_kind: string;
  flow_id?: string;
  flow_version_id?: string;
  ui: {
    steps: FlowRuntimeStep[];
  };
  capabilities?: Record<string, unknown>[];
  runtime_bindings?: Record<string, unknown>;
  protocol_context?: Record<string, unknown>;
}

export interface FlowRuntimeInteraction {
  id: string;
  state: string;
  flow_id: string;
  flow_version_id: string;
  current_node_id: string | null;
  current_step_id: string | null;
  expires_at: number;
  current_visit_id?: string | null;
  cancel_available?: boolean;
}

export interface FlowRuntimeStartRequest {
  flow_kind?: 'login' | 'registration' | 'approve' | 'account' | `custom:${string}`;
  target_type?: 'tenant' | 'oidc_client' | 'saml_sp';
  target_id?: string | null;
  client_id?: string;
  saml_sp_id?: string;
  scope?: string | string[];
  requested_scope?: string | string[];
  locale?: string;
  requested_locale?: string;
  authorization_challenge_id?: string;
  saml_request_id?: string;
  saml_login_nonce?: string;
  saml_sp_entity_id?: string;
  return_to?: string;
  resume_interaction_id?: string;
  /** Original credential visit; confirmed only from server-recorded forward ancestry. */
  resume_authentication?: { step_id: string; visit_id: string; method: string };
  contract_hash?: string;
  signature?: string;
}

export interface FlowRuntimeAuthenticationResult {
  direct_auth_artifact: string;
  expires_in: number;
}

export interface FlowRuntimeStartResponse {
  authentication?: FlowRuntimeAuthenticationResult;
  schema_version: string;
  interaction: FlowRuntimeInteraction;
  assignment?: {
    target_type: string;
    target_id: string | null;
    flow_kind: string;
  };
  contract: FlowRuntimeContract;
  contract_hash: string;
  signature: string;
  expires_in: number;
  resumed: boolean;
  /** Present when a signed resume recovers a completed interaction for its live session. */
  output?: FlowRuntimeSubmitResponse['output'];
  back_screens?: string[];
  authentication_continuation?: {
    step_id: string;
    visit_id: string;
    method: string;
    current_step_id: string;
    current_visit_id: string;
  };
}

export interface FlowRuntimeSubmitRequest {
  step_id: string;
  node_id?: string;
  selected_handle?: string;
  contract_hash: string;
  signature: string;
  input?: FlowRuntimeInput;
  visit_id?: string;
}

export interface FlowRuntimeSubmitResponse {
  authentication?: FlowRuntimeAuthenticationResult;
  schema_version: string;
  interaction: FlowRuntimeInteraction;
  step: FlowRuntimeStep | null;
  completed: boolean;
  output: {
    action: string;
    protocol_continuation?: Record<string, unknown>;
    redirect_url?: string;
  } | null;
  back_screens?: string[];
}

export interface FlowRuntimeBackRequest {
  step_id: string;
  node_id?: string;
  target_screen: string;
  contract_hash: string;
  signature: string;
  visit_id?: string;
}

export interface FlowRuntimeCancelRequest {
  contract_hash: string;
  signature: string;
  step_id?: string;
  node_id?: string;
}

export interface FlowRuntimeCancelResponse {
  redirect_url?: string;
  form_post?: { action: string; fields: Array<[string, string]> };
}

export interface FlowRuntimeEmailVerificationChallenge {
  available: boolean;
  challenge_id?: string;
  nonce?: string;
  expires_in?: number;
  interaction_id?: string;
  step_id?: string;
}

export interface StoredFlowRuntimeState {
  interaction_id: string;
  contract_hash: string;
  signature: string;
  post_auth_redirect?: string;
}

export type RuntimeAuthMethod =
  | 'passkey'
  | 'mail_otp'
  | 'mail_otp_totp'
  | 'totp'
  | 'external_idp'
  | 'directory_password';

export interface RuntimeExternalProviderLike {
  id: string;
  slug?: string;
  type: string;
}

export interface FlowRuntimeFailureBody {
  error: string;
  error_description?: string;
  error_uri?: string;
  category?: string;
  action?: string;
  interaction_id?: string;
  [key: string]: unknown;
}

/** Resolved, localized screen supplied by the server. The server validates submitted answers. */
export interface FlowRuntimeScreen {
  id: string;
  screen_key: string;
  display_name: string;
  description?: string | null;
  screen_kind:
    | 'registration'
    | 'profile_completion'
    | 'login'
    | 'consent'
    | 'code_input'
    | 'account'
    | 'custom';
  fields: FlowRuntimeScreenField[];
  settings?: Record<string, unknown>;
}

export interface FlowRuntimeScreenField {
  field: string;
  label: string;
  required: boolean;
  block_type?:
    | 'identity_field'
    | 'select'
    | 'radio'
    | 'checkbox'
    | 'auth_widget'
    | 'code_input_widget'
    | 'consent_widget'
    | 'heading'
    | 'text'
    | 'layout_row'
    | 'link'
    | 'divider'
    | 'security_verification'
    | 'guest_login_widget'
    | 'auth_switch_link'
    | `account_${string}`;
  block_id?: string;
  value_type?: 'text' | 'boolean' | null;
  auth_method?: string | null;
  code_input_mode?: 'auto' | 'mail_otp' | 'totp' | null;
  text?: string | null;
  help_text?: string | null;
  placeholder?: string | null;
  options?: Array<{ value: string; label: string }>;
  display_condition?: {
    mode: 'always' | 'feature_enabled' | 'hidden';
    feature?: string | null;
  } | null;
  layout_columns?: number | null;
  layout_column?: number | null;
  show_label?: boolean;
  href?: string | null;
  link_action?: 'url' | 'next' | 'back' | 'skip' | 'exit' | null;
  link_exit?: string | null;
  link_style?: 'text' | 'button' | null;
  consent_display?: 'modal' | 'inline' | null;
  consent_require_scroll?: boolean | null;
  store_to_profile?: boolean;
  answer_targets?: Array<'flow_event' | 'record'>;
}

export interface FlowRuntimeInput {
  fields?: Record<string, string | boolean | null>;
  consent_item_decisions?: Record<string, 'granted' | 'denied' | 'selected'>;
  consent_item_selected_values?: Record<string, string>;
  [key: string]: unknown;
}
