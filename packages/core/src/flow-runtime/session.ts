import { AuthrimError } from '../types/errors.js';
import type { AuthrimStorage } from '../providers/storage.js';
import { FlowRuntimeClient } from './client.js';
import { runtimeAllowsAuthenticationHandle } from './runtime-handles.js';
import type {
  FlowRuntimeStartResponse,
  FlowRuntimeStep,
  FlowRuntimeSubmitResponse,
  FlowRuntimeInput,
} from './types.js';

export interface FlowRuntimeView {
  interaction: FlowRuntimeStartResponse['interaction'];
  contract: FlowRuntimeStartResponse['contract'];
  step: FlowRuntimeStep | null;
  completed: boolean;
  output: FlowRuntimeSubmitResponse['output'];
  backScreens: readonly string[];
}

export interface FlowAuthenticationContext {
  readonly interactionId: string;
  readonly stepId: string;
  readonly visitId?: string | null;
  readonly authorizationChallengeId?: string;
  readonly kind: 'login' | 'registration';
  readonly expiresAt?: number;
}

/** One service's runtime interaction. Contracts are always obtained from the server. */
export class FlowRuntimeSession {
  private active: FlowRuntimeStartResponse | null = null;
  private output: FlowRuntimeSubmitResponse['output'] = null;
  private pending: Promise<unknown> | null = null;
  private generation = 0;
  // A forward transition made by this session may carry an outstanding sign-in to its code
  // screen. A back operation or a visit changed by another tab invalidates that permission.
  private authentication?: {
    context: FlowAuthenticationContext;
    method?: string;
    stepId: string | null;
    visitId?: string | null;
  };

  constructor(
    private readonly options: {
      client: FlowRuntimeClient;
      clientId: string;
      storage: AuthrimStorage;
      storageKey: string;
      scopes?: string[];
      /** Token-only platforms cannot execute steps that require a managed browser session. */
      authenticationOnly?: boolean;
    }
  ) {}

  private async exclusive<T>(operation: () => Promise<T>): Promise<T> {
    if (this.pending)
      throw new AuthrimError('interaction_required', 'Another Flow operation is in progress');
    const generation = this.generation;
    const task = operation();
    this.pending = task;
    try {
      const result = await task;
      if (generation !== this.generation) {
        await this.clear();
        throw new AuthrimError(
          'invalid_state',
          'The Flow was cleared while the operation was in progress'
        );
      }
      return result;
    } finally {
      this.pending = null;
    }
  }

  start(
    input: {
      kind?: 'login' | 'registration';
      locale?: string;
      authorizationChallengeId?: string;
    } = {}
  ): Promise<FlowRuntimeView> {
    return this.exclusive(async () => {
      // Explicit start is a new attempt. Automatic authentication uses signed resume instead.
      this.authentication = undefined;
      this.challengeId = undefined;
      this.output = null;
      return this.accept(
        await this.options.client.start({
          flow_kind: input.kind ?? 'login',
          client_id: this.options.clientId,
          scope: this.options.scopes,
          locale: input.locale,
          authorization_challenge_id: input.authorizationChallengeId,
        }),
        input.authorizationChallengeId
      );
    });
  }

  get(): Promise<FlowRuntimeView | null> {
    return this.exclusive(() =>
      this.active?.interaction.state === 'completed' ? Promise.resolve(this.view()) : this.resume()
    );
  }

  private async resume(): Promise<FlowRuntimeView | null> {
    const stored = this.active
      ? {
          interaction_id: this.active.interaction.id,
          contract_hash: this.active.contract_hash,
          signature: this.active.signature,
          authorization_challenge_id: this.challengeId,
          authentication: this.authentication,
        }
      : this.readStored(await this.options.storage.get(this.options.storageKey));
    if (!stored) return null;
    // The signed resume cannot select a different app, Flow or interaction.
    const response = await this.options.client.start({
      resume_interaction_id: stored.interaction_id,
      contract_hash: stored.contract_hash,
      signature: stored.signature,
      ...(stored.authentication?.context.visitId &&
        stored.authentication.method && {
          resume_authentication: {
            step_id: stored.authentication.context.stepId,
            visit_id: stored.authentication.context.visitId,
            method: stored.authentication.method,
          },
        }),
    });
    if (response.interaction.id !== stored.interaction_id)
      throw new AuthrimError('invalid_response', 'Flow resume changed interaction');
    if ('authentication' in stored) this.authentication = stored.authentication;
    if (
      this.authentication &&
      (response.interaction.current_step_id !== this.authentication.stepId ||
        response.interaction.current_visit_id !== this.authentication.visitId)
    ) {
      const continuation = response.authentication_continuation;
      if (
        continuation &&
        continuation.step_id === this.authentication.context.stepId &&
        continuation.visit_id === this.authentication.context.visitId &&
        continuation.method === this.authentication.method &&
        continuation.current_step_id === response.interaction.current_step_id &&
        continuation.current_visit_id === response.interaction.current_visit_id
      ) {
        this.authentication.stepId = continuation.current_step_id;
        this.authentication.visitId = continuation.current_visit_id;
      } else this.authentication = undefined;
    }
    return this.accept(response, stored.authorization_challenge_id);
  }

  private readStored(value: string | null): {
    interaction_id: string;
    contract_hash: string;
    signature: string;
    authorization_challenge_id?: string;
    authentication?: FlowRuntimeSession['authentication'];
  } | null {
    if (!value) return null;
    try {
      const parsed = JSON.parse(value);
      if (
        ['interaction_id', 'contract_hash', 'signature'].every(
          (k) => typeof parsed?.[k] === 'string' && parsed[k]
        ) &&
        (parsed.authorization_challenge_id === undefined ||
          typeof parsed.authorization_challenge_id === 'string') &&
        (parsed.authentication === undefined ||
          (parsed.authentication?.context?.interactionId === parsed.interaction_id &&
            typeof parsed.authentication.context.stepId === 'string' &&
            ['login', 'registration'].includes(parsed.authentication.context.kind) &&
            (parsed.authentication.stepId === null ||
              typeof parsed.authentication.stepId === 'string')))
      )
        return parsed;
    } catch {
      /* Invalid storage must not silently select the Default policy. */
    }
    throw new AuthrimError('invalid_state', 'Stored Flow state is invalid');
  }

  private challengeId?: string;
  private async accept(
    response: FlowRuntimeStartResponse,
    authorizationChallengeId?: string
  ): Promise<FlowRuntimeView> {
    if (
      response.schema_version !== 'authrim.login_ui.contract.v1' ||
      typeof response.interaction?.id !== 'string' ||
      !response.interaction.id ||
      !Number.isFinite(response.interaction.expires_at) ||
      typeof response.contract_hash !== 'string' ||
      !response.contract_hash ||
      typeof response.signature !== 'string' ||
      !response.signature ||
      !Array.isArray(response.contract?.ui?.steps) ||
      !response.contract.ui.steps.every(
        (step) =>
          step &&
          typeof step.id === 'string' &&
          typeof step.source_node_id === 'string' &&
          typeof step.component === 'string' &&
          typeof step.render === 'boolean'
      ) ||
      !['login', 'registration'].includes(response.contract.flow_kind)
    )
      throw new AuthrimError('invalid_response', 'Invalid service Flow contract');
    if (
      response.assignment?.target_type === 'oidc_client' &&
      response.assignment.target_id !== this.options.clientId
    )
      throw new AuthrimError('invalid_response', 'Flow contract belongs to another client');
    if (
      response.interaction.state === 'completed' &&
      (!response.output || typeof response.output.action !== 'string')
    )
      throw new AuthrimError('invalid_response', 'Completed Flow is missing its result');
    this.active = response;
    this.challengeId = authorizationChallengeId ?? this.challengeId;
    if (response.interaction.state === 'completed') {
      this.authentication = undefined;
      this.output = response.output ?? null;
      await this.options.storage.remove(this.options.storageKey);
    } else await this.persist();
    return this.view();
  }

  private async persist(): Promise<void> {
    const response = this.active!;
    await this.options.storage.set(
      this.options.storageKey,
      JSON.stringify({
        interaction_id: response.interaction.id,
        contract_hash: response.contract_hash,
        signature: response.signature,
        authorization_challenge_id: this.challengeId,
        authentication: this.authentication,
      })
    );
  }

  private view(): FlowRuntimeView {
    if (!this.active) throw new AuthrimError('invalid_state', 'No active Flow');
    const response = this.active!;
    const step =
      response.contract.ui.steps.find((s) => s.id === response.interaction.current_step_id) ?? null;
    if (!step && response.interaction.state === 'active')
      throw new AuthrimError('invalid_response', 'Current Flow step is missing');
    return JSON.parse(
      JSON.stringify({
        interaction: response.interaction,
        contract: response.contract,
        step,
        completed: response.interaction.state === 'completed',
        output: this.output,
        backScreens: response.back_screens ?? [],
      })
    );
  }

  /** Never treats a missing/empty method list or another step as permission to authenticate. */
  async prepare(
    method: string,
    kind: 'login' | 'registration',
    aliases: string[] = [],
    options: { continuation?: boolean } = {}
  ): Promise<FlowAuthenticationContext> {
    return this.exclusive(async () => {
      let view = await this.resume();
      if (!view)
        view = await this.accept(
          await this.options.client.start({
            flow_kind: kind,
            client_id: this.options.clientId,
            scope: this.options.scopes,
          })
        );
      const step = view.step;
      if (options.continuation && this.authentication?.method === method) {
        const pending = this.authentication;
        const source = view.contract.ui.steps.find(
          (candidate) => candidate.id === pending.context.stepId
        );
        const codeScreen =
          step?.component === 'email_verification' ||
          (step?.component === 'screen' &&
            step.config?.screen?.fields.some(
              (field) =>
                field.block_type === 'code_input_widget' &&
                ['auto', method].includes(field.code_input_mode ?? field.auth_method ?? 'auto')
            ));
        if (
          codeScreen &&
          source &&
          pending.context.kind === kind &&
          pending.context.interactionId === view.interaction.id &&
          pending.stepId === view.interaction.current_step_id &&
          pending.visitId === view.interaction.current_visit_id &&
          view.interaction.state === 'active' &&
          view.interaction.expires_at > Date.now() / 1000 &&
          source.config?.output_handles?.length &&
          runtimeAllowsAuthenticationHandle(
            { ...source, component: 'authentication_method_selector' },
            method,
            aliases
          )
        ) {
          return Object.freeze({ ...pending.context });
        }
      }
      if (
        view.contract.flow_kind !== kind ||
        view.interaction.state !== 'active' ||
        view.interaction.expires_at <= Date.now() / 1000 ||
        !step ||
        ![
          kind === 'registration'
            ? 'registration_method_selector'
            : 'authentication_method_selector',
          'screen',
        ].includes(step.component)
      )
        throw new AuthrimError(
          'interaction_required',
          'Complete the current Flow step before authenticating'
        );
      if (step.component === 'screen' && !this.screenOffersMethod(step, method, aliases))
        throw new AuthrimError(
          'access_denied',
          'The current screen does not offer this authentication method'
        );
      if (
        !Array.isArray(step.config?.output_handles) ||
        !step.config.output_handles.length ||
        !runtimeAllowsAuthenticationHandle(
          { ...step, component: 'authentication_method_selector' },
          method,
          aliases
        )
      )
        throw new AuthrimError(
          'access_denied',
          'This authentication method is not allowed by the service Flow',
          { details: { httpStatus: 403 } }
        );
      if (
        this.options.authenticationOnly &&
        (view.contract.ui.steps.some(
          (s) => s.render && s.id !== step.id && s.component !== 'completion'
        ) ||
          (step.content?.consent_policy &&
            Array.isArray((step.content.consent_policy as { items?: unknown[] }).items) &&
            (step.content.consent_policy as { items: unknown[] }).items.length > 0))
      )
        throw new AuthrimError(
          'interaction_required',
          'This Flow requires managed-session steps; use the hosted authorization flow or a configured cookie backend'
        );
      const context = Object.freeze({
        interactionId: view.interaction.id,
        stepId: step.id,
        visitId: view.interaction.current_visit_id,
        kind,
        authorizationChallengeId: this.challengeId,
        expiresAt: view.interaction.expires_at,
      });
      this.authentication = { context, method, stepId: step.id, visitId: context.visitId };
      await this.persist();
      return context;
    });
  }

  private screenOffersMethod(step: FlowRuntimeStep, method: string, aliases: string[]): boolean {
    let rowVisible = true;
    const visible = (condition?: { mode: string; feature?: string | null } | null) =>
      !condition ||
      condition.mode === 'always' ||
      (condition.mode === 'feature_enabled' &&
        !!condition.feature &&
        !!step.config?.output_handles?.includes(condition.feature));
    return (step.config?.screen?.fields ?? []).some((field) => {
      if (field.block_type === 'layout_row') {
        rowVisible = visible(field.display_condition);
        return false;
      }
      const widgetMethod = field.auth_method ?? 'passkey';
      return (
        rowVisible &&
        visible(field.display_condition) &&
        field.block_type === 'auth_widget' &&
        ([method, ...aliases].includes(widgetMethod) ||
          (widgetMethod === 'external_idp' && aliases.length > 0))
      );
    });
  }

  async assertCurrent(context: FlowAuthenticationContext): Promise<void> {
    const view = await this.get();
    if (
      !view ||
      view.interaction.id !== context.interactionId ||
      !this.authentication ||
      this.authentication.context.stepId !== context.stepId ||
      this.authentication.context.visitId !== context.visitId ||
      this.authentication.context.kind !== context.kind ||
      this.authentication.context.authorizationChallengeId !== context.authorizationChallengeId ||
      view.step?.id !== this.authentication.stepId ||
      view.interaction.current_visit_id !== this.authentication.visitId ||
      view.interaction.state !== 'active' ||
      view.interaction.expires_at <= Date.now() / 1000
    )
      throw new AuthrimError(
        'invalid_state',
        'The authentication attempt belongs to a different or expired Flow step'
      );
  }

  submit(
    input: { selectedHandle?: string; input?: FlowRuntimeInput; visitId?: string } = {}
  ): Promise<FlowRuntimeView> {
    return this.exclusive(async () => {
      if (!this.active) await this.resume();
      const current = this.view();
      if (input.visitId !== undefined && input.visitId !== current.interaction.current_visit_id)
        throw new AuthrimError('invalid_state', 'The form belongs to an earlier Flow visit');
      if (!current.step || current.completed)
        throw new AuthrimError('invalid_state', 'No active Flow step');
      return this.acceptSubmit(
        await this.options.client.submit(current.interaction.id, {
          step_id: current.step.id,
          node_id: current.step.source_node_id,
          visit_id: current.interaction.current_visit_id ?? undefined,
          contract_hash: this.active!.contract_hash,
          signature: this.active!.signature,
          selected_handle: input.selectedHandle,
          input: input.input,
        })
      );
    });
  }

  back(targetScreen: string): Promise<FlowRuntimeView> {
    return this.exclusive(async () => {
      if (!this.active) await this.resume();
      const current = this.view();
      if (!current.step) throw new AuthrimError('invalid_state', 'No active Flow step');
      const result = await this.options.client.back(current.interaction.id, {
        step_id: current.step.id,
        target_screen: targetScreen,
        visit_id: current.interaction.current_visit_id ?? undefined,
        contract_hash: this.active!.contract_hash,
        signature: this.active!.signature,
      });
      this.authentication = undefined;
      return this.acceptSubmit(result);
    });
  }

  cancel() {
    return this.exclusive(async () => {
      if (!this.active) await this.resume();
      if (!this.active) throw new AuthrimError('invalid_state', 'No active Flow');
      const result = await this.options.client.cancel(this.active.interaction.id, {
        contract_hash: this.active.contract_hash,
        signature: this.active.signature,
      });
      await this.clearState();
      return result;
    });
  }

  private async acceptSubmit(result: FlowRuntimeSubmitResponse) {
    if (result.interaction.id !== this.active!.interaction.id)
      throw new AuthrimError('invalid_response', 'Flow submit changed interaction');
    if (this.authentication) {
      if (
        this.active!.interaction.current_step_id === this.authentication.stepId &&
        this.active!.interaction.current_visit_id === this.authentication.visitId
      ) {
        this.authentication.stepId = result.interaction.current_step_id;
        this.authentication.visitId = result.interaction.current_visit_id;
      } else this.authentication = undefined;
    }
    this.output = result.output;
    const contract = this.active!.contract;
    if (result.step)
      contract.ui.steps = contract.ui.steps.map((s) =>
        s.id === result.step!.id ? result.step! : s
      );
    this.active = {
      ...this.active!,
      interaction: result.interaction,
      contract,
      back_screens: result.back_screens,
    };
    if (result.completed) {
      this.authentication = undefined;
      await this.options.storage.remove(this.options.storageKey);
    } else await this.persist();
    return this.view();
  }

  async clear(): Promise<void> {
    this.generation++;
    await this.clearState();
  }

  private async clearState(): Promise<void> {
    this.authentication = undefined;
    this.active = null;
    this.output = null;
    this.challengeId = undefined;
    await this.options.storage.remove(this.options.storageKey);
  }
}
