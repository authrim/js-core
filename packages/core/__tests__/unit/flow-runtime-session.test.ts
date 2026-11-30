import { beforeEach, describe, expect, it } from 'vitest';
import { FlowRuntimeClient, FlowRuntimeSession } from '../../src/index.js';
import { createMockHttp } from '../mocks/http.js';
import { createMockStorage } from '../mocks/storage.js';

describe('service Flow session', () => {
  const http = createMockHttp();
  const storage = createMockStorage();
  let methods: string[], state: string, visit: string;
  const contract = () => ({
    schema_version: 'authrim.login_ui.contract.v1',
    interaction: {
      id: 'int-a',
      state,
      current_node_id: 'auth',
      current_step_id: 'auth',
      current_visit_id: visit,
      flow_id: 'flow-a',
      flow_version_id: 'version-a',
      expires_at: Math.floor(Date.now() / 1000) + 600,
    },
    assignment: { target_type: 'oidc_client', target_id: 'app-a', flow_kind: 'login' },
    contract: {
      flow_kind: 'login',
      ui: {
        steps: [
          {
            id: 'auth',
            source_node_id: 'auth',
            render: true,
            component: 'authentication_method_selector',
            config: { output_handles: methods },
          },
        ],
      },
    },
    contract_hash: 'hash-a',
    signature: 'sig-a',
    expires_in: 600,
    resumed: false,
  });
  const session = () =>
    new FlowRuntimeSession({
      client: new FlowRuntimeClient({ issuer: 'https://auth.example', http }),
      clientId: 'app-a',
      storage,
      storageKey: 'flow',
    });
  beforeEach(() => {
    storage.store.clear();
    methods = ['passkey'];
    state = 'active';
    visit = 'visit-a';
    http.setHandler((url) => {
      if (url.endsWith('/cancel')) {
        state = 'failed';
        return { ok: true, status: 200, data: {} };
      }
      return { ok: true, status: 200, data: contract() };
    });
  });
  it('obtains a service contract and refuses methods it does not offer', async () => {
    const flow = session();
    await expect(flow.prepare('mail_otp', 'login')).rejects.toMatchObject({
      code: 'access_denied',
    });
    expect(await flow.prepare('passkey', 'login')).toMatchObject({
      interactionId: 'int-a',
      stepId: 'auth',
      visitId: 'visit-a',
    });
    methods = [];
    await expect(flow.prepare('passkey', 'login')).rejects.toMatchObject({ code: 'access_denied' });
  });
  it('resumes the same interaction after a new client and rejects a changed visit or cancellation', async () => {
    const first = session();
    const context = await first.prepare('passkey', 'login');
    const next = session();
    await expect(next.assertCurrent(context)).resolves.toBeUndefined();
    visit = 'visit-b';
    await expect(first.assertCurrent(context)).rejects.toMatchObject({ code: 'invalid_state' });
    await next.cancel();
    await expect(next.assertCurrent(context)).rejects.toMatchObject({ code: 'invalid_state' });
    expect(storage.store.size).toBe(0);
  });
  it('does not fall back to default authentication on disabled runtime or corrupted state', async () => {
    http.setHandler(() => ({
      ok: false,
      status: 403,
      data: { error: 'flow_runtime_disabled', error_code: 'AR_FLOW_DISABLED' },
    }));
    await expect(session().prepare('passkey', 'login')).rejects.toMatchObject({
      details: { httpStatus: 403, serverCode: 'AR_FLOW_DISABLED' },
    });
    await storage.set('flow', '{broken');
    await expect(session().get()).rejects.toMatchObject({ code: 'invalid_state' });
  });

  it.each([false, true])(
    'clears a definitively expired interaction (reload=%s) without starting a Flow',
    async (reload) => {
      const first = session();
      await first.start();
      await storage.set('other-client', 'keep');
      const flow = reload ? session() : first;
      http.setHandler(() => ({
        ok: false,
        status: 404,
        data: { error: 'interaction_not_found', error_code: 'AR_FLOW_RUNTIME_ERROR' },
      }));
      const count = http.calls.length;
      expect(await flow.get()).toBeNull();
      expect(http.calls.length).toBe(count + 1);
      expect(await storage.get('flow')).toBeNull();
      expect(await storage.get('other-client')).toBe('keep');
      expect(await flow.get()).toBeNull();
      expect(http.calls.length).toBe(count + 1);
    }
  );

  it.each([
    [503, 'interaction_not_found'],
    [404, 'flow_not_found'],
    [403, 'invalid_signature'],
  ])('preserves the attempt and surfaces %s/%s', async (status, error) => {
    await session().start();
    const stored = await storage.get('flow');
    http.setHandler(() => ({ ok: false, status, data: { error } }));
    await expect(session().get()).rejects.toBeDefined();
    expect(await storage.get('flow')).toBe(stored);
  });

  it('returns an independent view and rejects an operation cleared during its request', async () => {
    const flow = session();
    const view = await flow.start();
    view.step!.config!.output_handles = ['mail_otp'];
    await expect(flow.prepare('mail_otp', 'login')).rejects.toMatchObject({
      code: 'access_denied',
    });
    let release!: () => void;
    http.setHandler(async () => {
      await new Promise<void>((resolve) => {
        release = resolve;
      });
      return { ok: true, status: 200, data: contract() };
    });
    const pending = flow.get();
    await Promise.resolve();
    await flow.clear();
    release();
    await expect(pending).rejects.toMatchObject({ code: 'invalid_state' });
    expect(storage.store.size).toBe(0);
  });

  it('submits and goes back with the pinned contract and current visit, then returns structured cancellation', async () => {
    const consent = {
      id: 'consent',
      source_node_id: 'consent',
      component: 'consent_policy',
      render: true,
    };
    http.setHandler((url, options) => {
      const body = JSON.parse(String(options?.body));
      const response = contract();
      if (url.endsWith('/start'))
        return {
          ok: true,
          status: 200,
          data: {
            ...response,
            contract: {
              ...response.contract,
              ui: { steps: [...response.contract.ui.steps, consent] },
            },
          },
        };
      expect(body).toMatchObject({ contract_hash: 'hash-a', signature: 'sig-a' });
      if (url.endsWith('/cancel')) {
        expect(options?.headers?.['X-Authrim-Relay']).toBe('structured');
        return {
          ok: true,
          status: 200,
          data: { redirect_url: 'https://app.example/callback?error=access_denied' },
        };
      }
      expect(body.visit_id).toBe(visit);
      visit = url.endsWith('/back') ? 'visit-c' : 'visit-b';
      const step = url.endsWith('/back') ? response.contract.ui.steps[0] : consent;
      return {
        ok: true,
        status: 200,
        data: {
          schema_version: response.schema_version,
          interaction: {
            ...response.interaction,
            current_node_id: step.source_node_id,
            current_step_id: step.id,
            current_visit_id: visit,
          },
          step,
          completed: false,
          output: null,
          back_screens: ['auth'],
        },
      };
    });
    const flow = session();
    const context = await flow.prepare('passkey', 'login');
    expect((await flow.submit({ selectedHandle: 'passkey' })).step?.id).toBe('consent');
    expect((await flow.back('auth')).step?.id).toBe('auth');
    expect((await flow.cancel()).redirect_url).toContain('error=access_denied');
    await expect(flow.assertCurrent(context)).rejects.toMatchObject({ code: 'invalid_state' });
  });
  it('keeps a pending sign-in across its own forward transition and reload, but not a back visit', async () => {
    let current = 'auth';
    const response = () => {
      const data = contract();
      data.interaction.current_step_id = current;
      data.contract.ui.steps.push({
        id: 'code',
        source_node_id: 'code',
        render: true,
        component: 'screen',
        config: { output_handles: [] },
      });
      return data;
    };
    http.setHandler((url) => {
      if (url.endsWith('/submit')) {
        current = 'code';
        visit = 'visit-code';
      }
      if (url.endsWith('/back')) {
        current = 'auth';
        visit = 'visit-new-auth';
      }
      const data = response();
      return {
        ok: true,
        status: 200,
        data: /\/(submit|back)$/.test(url)
          ? {
              interaction: data.interaction,
              step: data.contract.ui.steps.find((s) => s.id === current),
              completed: false,
              output: null,
            }
          : data,
      };
    });
    methods = ['mail_otp'];
    const first = session();
    const context = await first.prepare('mail_otp', 'login');
    await first.submit({ selectedHandle: 'mail_otp', visitId: 'visit-a' });
    await expect(first.assertCurrent(context)).resolves.toBeUndefined();
    const reloaded = session();
    await expect(reloaded.assertCurrent(context)).resolves.toBeUndefined();
    await expect(reloaded.submit({ visitId: 'visit-a' })).rejects.toMatchObject({
      code: 'invalid_state',
    });
    await reloaded.back('auth');
    await expect(reloaded.assertCurrent(context)).rejects.toMatchObject({ code: 'invalid_state' });
  });

  it('requires both an offered auth widget and an explicit effective method list on a screen', async () => {
    http.setHandler(() => {
      const data = contract();
      Object.assign(data.contract.ui.steps[0], {
        component: 'screen',
        config: {
          output_handles: methods,
          screen: {
            fields: [{ field: 'auth.passkey', block_type: 'auth_widget', auth_method: 'passkey' }],
          },
        },
      });
      return { ok: true, status: 200, data };
    });
    await expect(session().prepare('passkey', 'login')).resolves.toMatchObject({ stepId: 'auth' });
    methods = ['passkey', 'mail_otp'];
    await expect(session().prepare('mail_otp', 'login')).rejects.toMatchObject({
      code: 'access_denied',
    });
    methods = [];
    await expect(session().prepare('passkey', 'login')).rejects.toMatchObject({
      code: 'access_denied',
    });
  });

  it('preserves field validation and recovery information from the server', async () => {
    const flow = session();
    await flow.start();
    http.setHandler(() => ({
      ok: false,
      status: 400,
      data: {
        error: 'invalid_screen_answers',
        error_code: 'AR_FLOW_SCREEN_ANSWERS_INVALID',
        field: 'department',
        problem: 'required',
        category: 'recoverable',
        action: 'retry_step',
        interaction_id: 'int-a',
      },
    }));
    await expect(flow.submit({ input: { fields: {} } })).rejects.toMatchObject({
      details: {
        field: 'department',
        problem: 'required',
        category: 'recoverable',
        action: 'retry_step',
        httpStatus: 400,
      },
    });
  });
  it('retains the credential when back is refused and invalidates it only after a successful back', async () => {
    const flow = session();
    const context = await flow.prepare('passkey', 'login');
    http.setHandler((url) =>
      url.endsWith('/back')
        ? { ok: false, status: 409, data: { error: 'back_not_allowed' } }
        : { ok: true, status: 200, data: contract() }
    );
    await expect(flow.back('unavailable')).rejects.toMatchObject({ details: { httpStatus: 409 } });
    await expect(flow.assertCurrent(context)).resolves.toBeUndefined();
  });

  it('resumes mail authentication at its code screen after reload and rechecks the source method policy', async () => {
    let atCode = false;
    http.setHandler((url) => {
      if (url.endsWith('/submit')) {
        atCode = true;
        visit = 'code-visit';
      }
      const data = contract();
      const code = {
        id: 'code',
        source_node_id: 'code',
        component: 'screen',
        render: true,
        config: {
          screen: {
            fields: [
              { field: 'code', block_type: 'code_input_widget', code_input_mode: 'mail_otp' },
            ],
          },
        },
      };
      data.contract.ui.steps.push(code as never);
      if (atCode) data.interaction.current_step_id = 'code';
      return {
        ok: true,
        status: 200,
        data: url.endsWith('/submit')
          ? { interaction: data.interaction, step: code, completed: false, output: null }
          : data,
      };
    });
    methods = ['mail_otp'];
    const flow = session();
    const context = await flow.prepare('mail_otp', 'login');
    await flow.submit({ selectedHandle: 'mail_otp' });
    const restored = session();
    await expect(
      restored.prepare('mail_otp', 'login', [], { continuation: true })
    ).resolves.toEqual(context);
    methods = ['passkey'];
    await expect(
      restored.prepare('mail_otp', 'login', [], { continuation: true })
    ).rejects.toMatchObject({ code: 'access_denied' });
  });

  it.each([true, false])(
    'restores a lost forward response only with matching server evidence (%s)',
    async (confirmed) => {
      let moved = false;
      methods = ['mail_otp'];
      http.setHandler((url, options) => {
        if (url.endsWith('/submit')) {
          moved = true;
          visit = 'code-visit';
          throw new Error('response lost after server commit');
        }
        const data = contract();
        const code = {
          id: 'code',
          source_node_id: 'code',
          component: 'screen',
          render: true,
          config: {},
        };
        data.contract.ui.steps.push(code as never);
        if (moved) {
          expect(JSON.parse(String(options?.body)).resume_authentication).toEqual({
            step_id: 'auth',
            visit_id: 'visit-a',
            method: 'mail_otp',
          });
          data.interaction.current_step_id = 'code';
        }
        return {
          ok: true,
          status: 200,
          data: {
            ...data,
            ...(moved
              ? {
                  authentication_continuation: {
                    step_id: 'auth',
                    visit_id: 'visit-a',
                    method: confirmed ? 'mail_otp' : 'passkey',
                    current_step_id: 'code',
                    current_visit_id: 'code-visit',
                  },
                }
              : {}),
          },
        };
      });
      const first = session();
      const context = await first.prepare('mail_otp', 'login');
      await expect(first.submit({ selectedHandle: 'mail_otp' })).rejects.toMatchObject({
        code: 'network_error',
      });
      const restored = session();
      const assertion = expect(restored.assertCurrent(context));
      if (confirmed) await assertion.resolves.toBeUndefined();
      else await assertion.rejects.toMatchObject({ code: 'invalid_state' });
    }
  );
  it.each([true, false])(
    'recovers a completed result after a lost response (%s)',
    async (hasOutput) => {
      const flow = session();
      await flow.start();
      const output = { action: 'continue_protocol', redirect_url: 'https://app.example/continue' };
      http.setHandler((url) => {
        if (url.endsWith('/submit')) throw new Error('response lost after completion');
        return {
          ok: true,
          status: 200,
          data: {
            ...contract(),
            interaction: {
              ...contract().interaction,
              state: 'completed',
              current_step_id: null,
              current_node_id: null,
              current_visit_id: null,
            },
            ...(hasOutput ? { output } : {}),
          },
        };
      });
      await expect(flow.submit()).rejects.toMatchObject({ code: 'network_error' });
      const restored = session();
      if (hasOutput) {
        expect(await restored.get()).toMatchObject({ completed: true, step: null, output });
        expect(storage.store.size).toBe(0);
        expect(await session().get()).toBeNull();
        expect((await restored.get())?.output).toEqual(output);
      } else {
        await expect(restored.get()).rejects.toMatchObject({ code: 'invalid_response' });
        expect(storage.store.size).toBe(1);
      }
    }
  );
  it.each(['get', 'authenticate'] as const)(
    'retries finalization through %s after reload without issuing early',
    async (retry) => {
      let current = 'auth',
        finalized = 0,
        failOnce = true;
      const view = () => ({
        ...contract(),
        interaction: {
          ...contract().interaction,
          current_step_id: current === 'done' ? null : current,
          state: current === 'done' ? 'completed' : 'active',
        },
        contract: {
          ...contract().contract,
          ui: {
            steps: [
              ...contract().contract.ui.steps,
              {
                id: 'consent',
                source_node_id: 'consent',
                component: 'consent_policy',
                render: true,
              },
            ],
          },
        },
        ...(current === 'done'
          ? {
              authentication: { direct_auth_artifact: 'final-proof', expires_in: 60 },
              output: { action: 'complete' },
            }
          : {}),
      });
      http.setHandler((url, options) => {
        if (url.endsWith('/authenticate'))
          return {
            ok: true,
            status: 200,
            data: { flow_authorization: 'flow_auth:only-this-flow', expires_in: 600 },
          };
        if (url.endsWith('/submit')) {
          expect(options?.headers?.['X-Authrim-Flow-Authorization']).toBe(
            'flow_auth:only-this-flow'
          );
          current = current === 'auth' ? 'consent' : 'done';
          return {
            ok: true,
            status: 200,
            data: {
              interaction: view().interaction,
              completed: current === 'done',
              step: current === 'consent' ? view().contract.ui.steps[1] : null,
              output: null,
              ...(current === 'done'
                ? {
                    authentication: { direct_auth_artifact: 'final-proof', expires_in: 60 },
                    output: { action: 'complete' },
                  }
                : {}),
            },
          };
        }
        return { ok: true, status: 200, data: view() };
      });
      const create = () =>
        new FlowRuntimeSession({
          client: new FlowRuntimeClient({ issuer: 'https://auth.example', http }),
          clientId: 'app-a',
          storage,
          storageKey: 'flow',
          onAuthenticated: async (proof) => {
            expect(current).toBe('done');
            expect(proof.artifact).toBe('final-proof');
            if (failOnce) {
              failOnce = false;
              throw new Error('transport unavailable');
            }
            return ++finalized;
          },
        });
      const flow = create(),
        context = await flow.prepare('passkey', 'login');
      const pending = await flow.authenticate(context, 'credential-proof', 'a'.repeat(43));
      expect(pending.view.step?.id).toBe('consent');
      expect(finalized).toBe(0);
      await expect(
        flow.authenticate({ ...context, interactionId: 'another-flow' }, 'proof', 'a'.repeat(43))
      ).rejects.toMatchObject({ code: 'invalid_state' });
      await expect(flow.authenticate(context, 'proof', 'b'.repeat(43))).rejects.toMatchObject({
        code: 'invalid_state',
      });
      const reloaded = create();
      expect((await reloaded.get())?.step?.id).toBe('consent');
      await expect(reloaded.submit({ selectedHandle: 'accepted' })).rejects.toThrow(
        'transport unavailable'
      );
      expect(storage.store.has('flow')).toBe(true);
      const calls = http.calls.filter((call) => call.url.endsWith('/authenticate')).length;
      const recovered =
        retry === 'get'
          ? await reloaded.get()
          : (await reloaded.authenticate(context, 'credential-proof', 'a'.repeat(43))).view;
      expect(recovered?.completed).toBe(true);
      expect(http.calls.filter((call) => call.url.endsWith('/authenticate'))).toHaveLength(calls);
      expect(finalized).toBe(1);
      expect(storage.store.has('flow')).toBe(false);
    }
  );

  it('rejects a restored pending authentication after another client signs out', async () => {
    let generation: string | null = null;
    http.setHandler((url) =>
      url.endsWith('/authenticate')
        ? {
            ok: true,
            status: 200,
            data: { flow_authorization: 'flow_auth:bounded', expires_in: 600 },
          }
        : {
            ok: true,
            status: 200,
            data: {
              ...contract(),
              contract: {
                ...contract().contract,
                ui: {
                  steps: [
                    {
                      ...contract().contract.ui.steps[0],
                      component: 'screen',
                      config: {
                        output_handles: ['passkey'],
                        screen: { fields: [{ block_type: 'auth_widget', auth_method: 'passkey' }] },
                      },
                    },
                  ],
                },
              },
            },
          }
    );
    const create = () =>
      new FlowRuntimeSession({
        client: new FlowRuntimeClient({ issuer: 'https://auth.example', http }),
        clientId: 'app-a',
        storage,
        storageKey: 'flow',
        authenticationGeneration: async () => generation,
        onAuthenticated: async () => {
          throw Error('must not finalize');
        },
      });
    const flow = create(),
      context = await flow.prepare('passkey', 'login');
    await flow.authenticate(context, 'proof', 'a'.repeat(43));
    generation = 'logged-out';
    await expect(create().get()).rejects.toMatchObject({ code: 'invalid_state' });
  });
});
