import { gzipSync } from 'node:zlib';

import { describe, it, expect, afterEach } from 'vitest';

import type { ResponseObserverCtx } from '@cindy/anthropic-compat-proxy';

import {
  createProviderUpstreamErrorObserver,
  reportProviderUpstreamError,
  setProviderUpstreamErrorBroadcaster,
  setProviderUpstreamHealthCapture,
  setProviderUpstreamSuccessObserver,
  type ProviderUpstreamErrorEvent,
} from '../provider-upstream-error-observer.js';

afterEach(() => {
  setProviderUpstreamErrorBroadcaster(() => {});
  setProviderUpstreamHealthCapture(() => undefined);
  setProviderUpstreamSuccessObserver(() => undefined);
});

function ctx(over: Partial<ResponseObserverCtx> = {}): ResponseObserverCtx {
  return {
    reqId: 1,
    method: 'POST',
    url: '/v1/messages',
    upstreamBase: 'https://relay.example',
    status: 401,
    requestHeaders: { 'x-claude-code-session-id': 'sdk-1' },
    responseHeaders: {},
    requestBody: Buffer.alloc(0),
    ...over,
  };
}

function drive(observer: ReturnType<typeof createProviderUpstreamErrorObserver>, c: ResponseObserverCtx, body: Buffer): boolean {
  const sink = observer(c);
  if (!sink) return false;
  sink.onData?.(body);
  sink.onEnd?.();
  return true;
}

describe('createProviderUpstreamErrorObserver', () => {
  it('observes completed text only for a verified direct Responses request', () => {
    let completed = 0;
    setProviderUpstreamSuccessObserver((session, id, agent, response) =>
      session === 'direct' && id === 'key' && agent === 'codex' && response.outboundHeaders?.authorization === 'Bearer FAKE'
        ? () => { completed++; } : undefined);
    const observer = createProviderUpstreamErrorObserver({
      agent: 'codex', resolveUserProviderId: () => 'key', resolveUserSessionId: headers => headers.session ?? null,
    });
    const response = ctx({ status: 200, url: '/v1/responses', requestHeaders: { session: 'direct' },
      outboundHeaders: { authorization: 'Bearer FAKE' }, responseHeaders: { 'content-type': 'text/event-stream' } });
    const text = 'data: {"type":"response.output_text.delta","delta":"Hello"}\n\n';
    const done = 'data: {"type":"response.completed","response":{"status":"completed"}}\n\n';
    const sink = observer(response);
    expect(completed).toBe(0);
    sink?.onEnd?.();
    drive(observer, response, Buffer.from(done));
    drive(observer, response, Buffer.from(text));
    drive(observer, { ...response, requestHeaders: { session: 'group' } }, Buffer.from(text + done));
    expect(completed).toBe(0);
    const stream = observer(response);
    stream?.onData?.(Buffer.from(text + done.slice(0, 20)));
    expect(completed).toBe(0);
    stream?.onData?.(Buffer.from(done.slice(20)));
    expect(completed).toBe(1);
  });

  it('records Pi account health from authenticated upstream error responses', () => {
    const observed: unknown[] = [];
    const events: ProviderUpstreamErrorEvent[] = [];
    setProviderUpstreamErrorBroadcaster(event => events.push(event));
    setProviderUpstreamHealthCapture((id, agent, upstream, authorization) =>
      id === 'test-key' && agent === 'pi' && upstream === 'https://api.openai.com/v1'
        && authorization === 'Bearer fixture'
        ? async (result, retryAt) => { observed.push({ ...result, retryAt }); } : undefined);
    const observer = createProviderUpstreamErrorObserver({
      agent: 'pi', healthOnly: true, resolveUserProviderId: () => 'test-key', now: () => 1000,
    });
    const input = { status: 429, upstreamBase: 'https://api.openai.com/v1',
      outboundHeaders: { authorization: 'Bearer fixture' } };
    expect(drive(observer, ctx({ ...input, outboundHeaders: {} }), Buffer.from('{}'))).toBe(false);
    drive(observer, ctx(input), Buffer.from('{"error":{"code":"credit_balance_exhausted"}}'));
    drive(observer, ctx({ ...input, responseHeaders: { 'retry-after': '7' } }), Buffer.from('{"error":{"code":"rate_limit_exceeded"}}'));
    drive(observer, ctx({ ...input, status: 529 }), Buffer.from('{"error":{"code":"overloaded"}}'));
    expect(observed).toEqual([
      { ok: false, code: 'QUOTA_EXCEEDED', billingCode: 'credit_balance_exhausted', retryAt: undefined },
      { ok: false, code: 'RATE_LIMITED', retryAt: 8000 },
      { ok: false, code: 'RATE_LIMITED', retryAt: 121_000 },
    ]);
    expect(events).toEqual([]);
  });

  it('broadcasts Unknown name field rejections as WIRE_INCOMPATIBLE', () => {
    const events: ProviderUpstreamErrorEvent[] = [];
    setProviderUpstreamErrorBroadcaster((e) => events.push(e));
    const observer = createProviderUpstreamErrorObserver({
      agent: 'claude-code',
      resolveUserProviderId: () => 'my-relay',
    });
    drive(observer, ctx({ status: 400 }), Buffer.from(JSON.stringify({ error: {
      message: 'Invalid JSON payload received. Unknown name "messages": Cannot find field.',
    } })));
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({
      status: 400, code: 'WIRE_INCOMPATIBLE', retryable: false,
    });
  });

  it('status < 400 → null sink（不 tee）', () => {
    const observer = createProviderUpstreamErrorObserver({
      agent: 'claude-code',
      resolveUserProviderId: () => 'my-relay',
    });
    expect(observer(ctx({ status: 200 }))).toBeNull();
  });

  it('反解不到 user 供应商 → null sink（内置来源流量不广播）', () => {
    const observer = createProviderUpstreamErrorObserver({
      agent: 'claude-code',
      resolveUserProviderId: () => null,
    });
    expect(observer(ctx({ status: 401 }))).toBeNull();
  });

  it('401 → 广播 AUTH_INVALID 结构化事件', () => {
    const events: ProviderUpstreamErrorEvent[] = [];
    setProviderUpstreamErrorBroadcaster((e) => events.push(e));
    const observer = createProviderUpstreamErrorObserver({
      agent: 'claude-code',
      resolveUserProviderId: () => 'my-relay',
      resolveUserProviderName: () => '测试网关',
    });
    drive(
      observer,
      ctx({ status: 401 }),
      Buffer.from('{"error":{"type":"authentication_error"},"Received API Key":"creds-live-123456789"}'),
    );
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({
      agent: 'claude-code',
      providerId: 'my-relay',
      providerName: '测试网关',
      code: 'AUTH_INVALID',
      retryable: false,
      status: 401,
      errorType: 'authentication_error',
      reqId: 1,
    });
    expect(events[0]?.detail).not.toContain('creds-live-123456789');
  });

  it('400 中转层路由拒绝 → 透传 errorType（agent_router_api_error）与 reqId（#2333）', () => {
    const events: ProviderUpstreamErrorEvent[] = [];
    setProviderUpstreamErrorBroadcaster((e) => events.push(e));
    const observer = createProviderUpstreamErrorObserver({
      agent: 'claude-code',
      resolveUserProviderId: () => 'ag-claude',
    });
    drive(
      observer,
      ctx({ status: 400, reqId: 714 }),
      Buffer.from('{"error":{"type":"agent_router_api_error","message":"content-blocked"}}'),
    );
    expect(events[0]).toMatchObject({
      status: 400,
      errorType: 'agent_router_api_error',
      reqId: 714,
      code: 'UNKNOWN',
    });
  });

  it('非 JSON 错误体 → errorType 缺省（不因解析失败丢事件）', () => {
    const events: ProviderUpstreamErrorEvent[] = [];
    setProviderUpstreamErrorBroadcaster((e) => events.push(e));
    const observer = createProviderUpstreamErrorObserver({
      agent: 'claude-code',
      resolveUserProviderId: () => 'my-relay',
    });
    drive(observer, ctx({ status: 400 }), Buffer.from('Bad Gateway'));
    expect(events[0]?.errorType).toBeUndefined();
    expect(events[0]?.status).toBe(400);
  });

  it('截断到一半的 JSON 错误体 → errorType 缺省（body 截断不致命）', () => {
    const events: ProviderUpstreamErrorEvent[] = [];
    setProviderUpstreamErrorBroadcaster((e) => events.push(e));
    const observer = createProviderUpstreamErrorObserver({
      agent: 'claude-code',
      resolveUserProviderId: () => 'my-relay',
    });
    drive(observer, ctx({ status: 400 }), Buffer.from('{"error":{"type":"invalid_request_error"'));
    expect(events[0]?.errorType).toBeUndefined();
  });

  it('errorType 走 fail-closed 白名单：未知 / 凭证形 / 非惯例形态一律缺省', () => {
    const events: ProviderUpstreamErrorEvent[] = [];
    setProviderUpstreamErrorBroadcaster((e) => events.push(e));
    let t = 1_000;
    const observer = createProviderUpstreamErrorObserver({
      agent: 'claude-code',
      resolveUserProviderId: () => 'my-relay',
      now: () => t,
    });
    const credShapes = [
      ['sk', 'live', '1234567890abcdef'].join('-'),
      ['sk', 'live', '1234567890abcdef'].join('_'),
      ['pk', 'test', '1234567890abcdef'].join('.'),
      ['ak', 'live', '1234567890abcdef'].join('_'),
      ['ghp', 'abcdefghijklmnopqrstuvwxyz0123456789'].join('_'),
      'bearer_abc123',
    ];
    const badTypes = [...credShapes, 'unknown_new_error_type', 'agent.router_api_error', 'a'.repeat(80), 'has space'];
    for (const bad of badTypes) {
      drive(observer, ctx({ status: 400 }), Buffer.from(JSON.stringify({ error: { type: bad } })));
      t += 31_000;
    }
    drive(
      observer,
      ctx({ status: 400 }),
      Buffer.from('{"error":{"type":"agent_router_api_error"}}'),
    );
    expect(events.map((e) => e.errorType)).toEqual([
      ...Array.from({ length: 10 }, () => undefined),
      'agent_router_api_error',
    ]);
  });

  it('同 (sessionId, providerId, code) 30s 内节流；不同会话 / 不同 code / 不同 provider 不互相压制', () => {
    const events: ProviderUpstreamErrorEvent[] = [];
    setProviderUpstreamErrorBroadcaster((e) => events.push(e));
    let t = 1_000;
    const observer = createProviderUpstreamErrorObserver({
      agent: 'codex',
      resolveSessionId: (h) => h['x-session'] ?? null,
      resolveUserProviderId: (h) => h['x-provider'] ?? null,
      now: () => t,
    });
    const c = (provider: string, status: number, session?: string) =>
      ctx({ status, requestHeaders: { 'x-provider': provider, ...(session ? { 'x-session': session } : {}) } });

    drive(observer, c('p1', 401, 'bg-session'), Buffer.from(''));
    t += 1_000;
    drive(observer, c('p1', 401, 'bg-session'), Buffer.from(''));
    t += 1_000;
    drive(observer, c('p1', 401, 'fg-session'), Buffer.from(''));
    t += 1_000;
    drive(observer, c('p1', 429, 'bg-session'), Buffer.from(''));
    drive(observer, c('p2', 401, 'bg-session'), Buffer.from(''));
    t += 31_000;
    drive(observer, c('p1', 401, 'bg-session'), Buffer.from(''));

    expect(events.map((e) => `${e.sessionId ?? ''}:${e.providerId}:${e.code}`)).toEqual([
      'bg-session:p1:AUTH_INVALID',
      'fg-session:p1:AUTH_INVALID',
      'bg-session:p1:RATE_LIMITED',
      'bg-session:p2:AUTH_INVALID',
      'bg-session:p1:AUTH_INVALID',
    ]);
  });

  it('resolveSessionId 优先归属事件会话，缺省时回退到 resolveUserSessionId', () => {
    const events: ProviderUpstreamErrorEvent[] = [];
    setProviderUpstreamErrorBroadcaster((e) => events.push(e));

    const explicitObserver = createProviderUpstreamErrorObserver({
      agent: 'codex',
      resolveSessionId: () => 'parent-session',
      resolveUserSessionId: () => null,
      resolveUserProviderId: () => 'byok-openai',
    });
    drive(explicitObserver, ctx({ status: 401 }), Buffer.from(''));

    const fallbackObserver = createProviderUpstreamErrorObserver({
      agent: 'codex',
      resolveUserSessionId: () => 'direct-session',
      resolveUserProviderId: () => 'byok-openai',
    });
    drive(fallbackObserver, ctx({ status: 401 }), Buffer.from(''));

    expect(events.map((e) => e.sessionId)).toEqual(['parent-session', 'direct-session']);
  });

  it('529 与 429 分桶节流：同一会话 30s 内先 529 后 429 时不压制 429', () => {
    const events: ProviderUpstreamErrorEvent[] = [];
    setProviderUpstreamErrorBroadcaster((e) => events.push(e));
    let t = 1_000;
    const observer = createProviderUpstreamErrorObserver({
      agent: 'claude-code',
      resolveSessionId: () => 'fg-session',
      resolveUserProviderId: () => 'p1',
      now: () => t,
    });

    drive(observer, ctx({ status: 529 }), Buffer.from('{"error":{"type":"overloaded_error"}}'));
    t += 1_000;
    drive(observer, ctx({ status: 529 }), Buffer.from('{"error":{"type":"overloaded_error"}}'));
    t += 1_000;
    drive(observer, ctx({ status: 429 }), Buffer.from('{"error":{"type":"rate_limit_error"}}'));
    t += 1_000;
    drive(observer, ctx({ status: 429 }), Buffer.from('{"error":{"type":"rate_limit_error"}}'));

    expect(events.map((e) => `${e.status}:${e.code}`)).toEqual([
      '529:RATE_LIMITED',
      '429:RATE_LIMITED',
    ]);
  });

  it('count_tokens 404 → null sink（上游未实现辅助端点，不弹「检查基础 URL」误报）', () => {
    const events: ProviderUpstreamErrorEvent[] = [];
    setProviderUpstreamErrorBroadcaster((e) => events.push(e));
    const observer = createProviderUpstreamErrorObserver({
      agent: 'claude-code',
      resolveUserProviderId: () => 'kimi-moonshot',
    });
    expect(observer(ctx({ status: 404, url: '/v1/messages/count_tokens?beta=true' }))).toBeNull();
    expect(observer(ctx({ status: 404, url: '/v1/messages/count_tokens' }))).toBeNull();
    expect(events).toHaveLength(0);
    drive(observer, ctx({ status: 401, url: '/v1/messages/count_tokens?beta=true' }), Buffer.from(''));
    expect(events.map((e) => e.code)).toEqual(['AUTH_INVALID']);
    drive(observer, ctx({ status: 404, url: '/v1/messages?beta=true' }), Buffer.from('{"error":"url.not_found"}'));
    expect(events.map((e) => e.code)).toEqual(['AUTH_INVALID', 'ENDPOINT_NOT_FOUND']);
  });

  it('gzip 错误体按 content-encoding 解压后分类（400 模型不存在 → MODEL_NOT_FOUND）', () => {
    const events: ProviderUpstreamErrorEvent[] = [];
    setProviderUpstreamErrorBroadcaster((e) => events.push(e));
    const observer = createProviderUpstreamErrorObserver({
      agent: 'claude-code',
      resolveUserProviderId: () => 'my-relay',
    });
    const gz = gzipSync(Buffer.from('{"error":{"message":"model: glm-x not found"}}'));
    drive(observer, ctx({ status: 400, responseHeaders: { 'content-encoding': 'gzip' } }), gz);
    expect(events[0]?.code).toBe('MODEL_NOT_FOUND');
  });

  it('logs sanitized diagnostic details on observer errors while omitting paths, credentials, observeHealth details, and healthOnly runs', () => {
    const events: ProviderUpstreamErrorEvent[] = [];
    const logged: Array<{ message: string; ctx?: Record<string, unknown> }> = [];
    const logger = {
      warn: (message: string, context?: Record<string, unknown>) => {
        logged.push({ message, ctx: context });
      },
    };
    setProviderUpstreamErrorBroadcaster((e) => events.push(e));
    let t = 1_000;
    const observer = createProviderUpstreamErrorObserver({
      agent: 'claude-code',
      resolveSessionId: () => 'fg-session',
      resolveUserProviderId: () => 'command-code',
      resolveUserProviderName: () => 'Command Code',
      now: () => t,
      logger,
    });

    drive(
      observer,
      ctx({
        status: 400,
        reqId: 42,
        upstreamBase: 'https://api.commandcode.ai/provider/v1?secret=abc',
      }),
      Buffer.from('{"error":{"type":"agent_router_api_error","message":"blocked x-api-key: sk-secret-123456"}}'),
    );
    t += 1_000;
    drive(
      observer,
      ctx({ status: 400, reqId: 43, upstreamBase: 'https://api.commandcode.ai/provider/v1' }),
      Buffer.from('{"error":{"message":"duplicate within throttle"}}'),
    );

    expect(logged).toHaveLength(1);
    expect(logged[0]?.message).toBe('provider upstream request failed');
    expect(logged[0]?.ctx).toMatchObject({
      agent: 'claude-code',
      providerId: 'command-code',
      sessionId: 'fg-session',
      upstream: 'https://api.commandcode.ai',
      status: 400,
      code: 'UNKNOWN',
      retryable: false,
      errorType: 'agent_router_api_error',
      reqId: 42,
    });
    expect(String(logged[0]?.ctx?.detail)).toContain('blocked');
    expect(String(logged[0]?.ctx?.detail)).not.toContain('sk-secret-123456');
    expect(String(logged[0]?.ctx?.upstream)).not.toContain('/provider/v1');
    expect(String(logged[0]?.ctx?.upstream)).not.toContain('secret=abc');

    setProviderUpstreamHealthCapture(() => async () => {});
    drive(
      observer,
      ctx({
        status: 429,
        reqId: 44,
        upstreamBase: 'https://api.openai.com/v1',
        outboundHeaders: { authorization: 'Bearer pool-token' },
      }),
      Buffer.from('{"error":{"type":"rate_limit_error","message":"account pool private body"}}'),
    );
    expect(logged).toHaveLength(2);
    expect(logged[1]?.ctx?.detail).toBeUndefined();

    const healthOnlyObserver = createProviderUpstreamErrorObserver({
      agent: 'pi',
      healthOnly: true,
      resolveUserProviderId: () => 'test-key',
      logger,
    });
    drive(healthOnlyObserver, ctx({ status: 429 }), Buffer.from('{"error":{"code":"rate_limit_exceeded"}}'));
    expect(logged).toHaveLength(2);
  });

  it('redacts opaque credentials inside escaped nested JSON error messages while preserving benign prose', () => {
    const events: ProviderUpstreamErrorEvent[] = [];
    const logged: Array<{ message: string; ctx?: Record<string, unknown> }> = [];
    setProviderUpstreamErrorBroadcaster((e) => events.push(e));
    const observer = createProviderUpstreamErrorObserver({
      agent: 'claude-code',
      resolveSessionId: () => 'fg-session',
      resolveUserProviderId: () => 'command-code',
      resolveUserProviderName: () => 'Command Code',
      logger: {
        warn: (message: string, context?: Record<string, unknown>) => {
          logged.push({ message, ctx: context });
        },
      },
    });

    const nestedBody = JSON.stringify({
      error: {
        type: 'agent_router_api_error',
        message:
          'missing authorization header upstream: {\\"x-api-key\\":\\"opaque-credential-123456\\",\\"authorization\\":\\"CustomScheme opaque-auth-789\\",\\"x-goog-api-key\\":\\"opaque-goog-999\\",\\"model\\":\\"claude\\"}',
      },
    });
    drive(observer, ctx({ status: 400, reqId: 55 }), Buffer.from(nestedBody));

    expect(logged).toHaveLength(1);
    const detail = String(logged[0]?.ctx?.detail ?? '');
    expect(detail).toContain('missing authorization header upstream');
    expect(detail).toContain('claude');
    expect(detail).not.toContain('opaque-credential-123456');
    expect(detail).not.toContain('opaque-auth-789');
    expect(detail).not.toContain('opaque-goog-999');
    expect(String(events[0]?.detail ?? '')).not.toContain('opaque-credential-123456');

    const singleEscapedBody =
      '{"error":{"message":"serialized headers {\\"x-api-key\\":\\"opaque-single-111\\",\\"authorization\\":\\"Basic dXNlcjpwYXNz\\"}"}}';
    drive(observer, ctx({ status: 403, reqId: 56 }), Buffer.from(singleEscapedBody));
    expect(logged).toHaveLength(2);
    const singleDetail = String(logged[1]?.ctx?.detail ?? '');
    expect(singleDetail).not.toContain('opaque-single-111');
    expect(singleDetail).not.toContain('dXNlcjpwYXNz');
    expect(String(events[1]?.detail ?? '')).not.toContain('opaque-single-111');
  });

  it('redacts opaque outbound credentials by value, prose API key messages, and omits detail on AUTH_INVALID logs', () => {
    const events: ProviderUpstreamErrorEvent[] = [];
    const logged: Array<{ message: string; ctx?: Record<string, unknown> }> = [];
    setProviderUpstreamErrorBroadcaster((e) => events.push(e));
    let t = 1_000;
    const observer = createProviderUpstreamErrorObserver({
      agent: 'claude-code',
      resolveSessionId: () => 'fg-session',
      resolveUserProviderId: () => 'custom-relay',
      resolveUserProviderName: () => 'Custom Relay',
      now: () => t,
      logger: {
        warn: (message: string, context?: Record<string, unknown>) => {
          logged.push({ message, ctx: context });
        },
      },
    });

    drive(
      observer,
      ctx({
        status: 400,
        reqId: 60,
        outboundHeaders: { authorization: 'Bearer opaque-echoed-no-label-999' },
      }),
      Buffer.from('{"error":{"message":"gateway rejected opaque-echoed-no-label-999"}}'),
    );
    t += 31_000;
    drive(
      observer,
      ctx({ status: 400, reqId: 61 }),
      Buffer.from('{"error":{"message":"Incorrect API key provided: opaque-prose-key-777."}}'),
    );
    t += 31_000;
    drive(
      observer,
      ctx({ status: 401, reqId: 62 }),
      Buffer.from('{"error":{"message":"unrecognized credential opaque-401-secret"}}'),
    );

    expect(logged).toHaveLength(3);
    expect(String(logged[0]?.ctx?.detail ?? '')).not.toContain('opaque-echoed-no-label-999');
    expect(String(events[0]?.detail ?? '')).not.toContain('opaque-echoed-no-label-999');
    expect(String(logged[1]?.ctx?.detail ?? '')).not.toContain('opaque-prose-key-777');
    expect(String(events[1]?.detail ?? '')).not.toContain('opaque-prose-key-777');
    expect(logged[2]?.ctx?.code).toBe('AUTH_INVALID');
    expect(logged[2]?.ctx?.detail).toBeUndefined();

    t += 31_000;
    const boundarySecret = 'SUPER_LONG_OPAQUE_SECRET_1234567890_ABCDEFGH';
    drive(
      observer,
      ctx({
        status: 400,
        reqId: 63,
        outboundHeaders: { 'x-api-key': boundarySecret },
      }),
      Buffer.from(`${'x'.repeat(480)}${boundarySecret}`),
    );
    expect(logged).toHaveLength(4);
    expect(String(logged[3]?.ctx?.detail ?? '')).not.toContain('SUPER_LONG_OPAQUE_SE');
    expect(String(events[3]?.detail ?? '')).not.toContain('SUPER_LONG_OPAQUE_SE');

    t += 31_000;
    const basicHeader = `Basic ${Buffer.from('opaque-basic-principal-123:super-basic-pass-999').toString('base64')}`;
    drive(
      observer,
      ctx({
        status: 403,
        reqId: 64,
        upstreamBase: 'https://opaque-url-user-456:x-oauth-basic@api.example.com/v1',
        outboundHeaders: { authorization: basicHeader },
      }),
      Buffer.from(
        '{"error":{"message":"Gateway rejected principal opaque-basic-principal-123 pass super-basic-pass-999 url opaque-url-user-456"}}',
      ),
    );
    expect(logged).toHaveLength(5);
    const basicLogDetail = String(logged[4]?.ctx?.detail ?? '');
    expect(basicLogDetail).not.toContain('opaque-basic-principal-123');
    expect(basicLogDetail).not.toContain('super-basic-pass-999');
    expect(basicLogDetail).not.toContain('opaque-url-user-456');

    t += 31_000;
    const userOnlyBasicHeader = `Basic ${Buffer.from('opaque-basic-user-key-777:').toString('base64')}`;
    drive(
      observer,
      ctx({
        status: 403,
        reqId: 65,
        url: '/v1beta/models/gemini:generateContent?key=opaque-query-key-888',
        outboundHeaders: {
          Cookie: 'sid=opaque-session-123456; csrf="quoted-csrf-789"; enc=opaque%2Btok%2F999',
          authorization: userOnlyBasicHeader,
        },
      }),
      Buffer.from(
        'Gateway rejected session opaque-session-123456, csrf quoted-csrf-789, decoded opaque+tok/999, query opaque-query-key-888, basic opaque-basic-user-key-777',
      ),
    );
    expect(logged).toHaveLength(6);
    const cookieLogDetail = String(logged[5]?.ctx?.detail ?? '');
    expect(cookieLogDetail).not.toContain('opaque-session-123456');
    expect(cookieLogDetail).not.toContain('quoted-csrf-789');
    expect(cookieLogDetail).not.toContain('opaque+tok/999');
    expect(cookieLogDetail).not.toContain('opaque-query-key-888');
    expect(cookieLogDetail).not.toContain('opaque-basic-user-key-777');
    expect(cookieLogDetail).toContain('Gateway rejected session <redacted>');
    expect(String(events[5]?.detail ?? '')).not.toContain('opaque-session-123456');

    t += 31_000;
    drive(
      observer,
      ctx({
        status: 403,
        reqId: 66,
        requestHeaders: {
          'x-claude-code-session-id': 'sdk-session-visible',
          'x-cindy-pi-session-id': 'pi-session-visible',
          'x-cindy-pi-session-token': 'opaque-pi-token-111',
          'x-cindy-proxy-token': 'opaque-proxy-token-222',
        },
        outboundHeaders: {
          'x-cindy-api-key': 'opaque-cindy-key-333',
        },
      }),
      Buffer.from(
        'sdk-session-visible pi-session-visible rejected opaque-pi-token-111 opaque-proxy-token-222 opaque-cindy-key-333',
      ),
    );
    expect(logged).toHaveLength(7);
    const cindyHeaderDetail = String(logged[6]?.ctx?.detail ?? '');
    expect(cindyHeaderDetail).toContain('sdk-session-visible');
    expect(cindyHeaderDetail).toContain('pi-session-visible');
    expect(cindyHeaderDetail).not.toContain('opaque-pi-token-111');
    expect(cindyHeaderDetail).not.toContain('opaque-proxy-token-222');
    expect(cindyHeaderDetail).not.toContain('opaque-cindy-key-333');
  });
});

describe('reportProviderUpstreamError (localHandler 桥接路径)', () => {
  it('提取 errorType；无 reqId（桥接绕开 compat-proxy 转发层，与 observer 一致）', () => {
    const events: ProviderUpstreamErrorEvent[] = [];
    setProviderUpstreamErrorBroadcaster((e) => events.push(e));
    reportProviderUpstreamError({
      agent: 'codex',
      providerId: 'ag-claude',
      providerName: 'ag-Claude',
      status: 400,
      bodyText: '{"error":{"type":"agent_router_api_error","message":"content-blocked"}}',
    });
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({
      agent: 'codex',
      providerId: 'ag-claude',
      providerName: 'ag-Claude',
      status: 400,
      code: 'UNKNOWN',
      errorType: 'agent_router_api_error',
    });
    expect(events[0]?.reqId).toBeUndefined();
  });

  it('接受 responses-chat bridge 解包后的 streamed error（{type} 无 error 包装）', () => {
    const events: ProviderUpstreamErrorEvent[] = [];
    setProviderUpstreamErrorBroadcaster((e) => events.push(e));
    reportProviderUpstreamError({
      agent: 'codex',
      providerId: 'my-relay',
      status: 502,
      bodyText: '{"type":"upstream_error","message":"boom","status":502}',
    });
    expect(events[0]?.errorType).toBe('upstream_error');
    expect(events[0]?.status).toBe(502);
  });

  it('同 (agent, sessionId, providerId, code) 30s 内节流；不同会话不互相压制并透传 sessionId', () => {
    const events: ProviderUpstreamErrorEvent[] = [];
    setProviderUpstreamErrorBroadcaster((e) => events.push(e));
    let t = 1_000;
    reportProviderUpstreamError({
      agent: 'codex',
      providerId: 'p1',
      sessionId: 'bg-session',
      status: 400,
      bodyText: '{"error":{"type":"api_error"}}',
      now: () => t,
    });
    t += 1_000;
    reportProviderUpstreamError({
      agent: 'codex',
      providerId: 'p1',
      sessionId: 'bg-session',
      status: 400,
      bodyText: '{"error":{"type":"timeout_error"}}',
      now: () => t,
    });
    t += 1_000;
    reportProviderUpstreamError({
      agent: 'codex',
      providerId: 'p1',
      sessionId: 'fg-session',
      status: 400,
      bodyText: '{"error":{"type":"invalid_request_error"}}',
      now: () => t,
    });
    expect(events).toHaveLength(2);
    expect(events[0]).toMatchObject({ sessionId: 'bg-session', errorType: 'api_error' });
    expect(events[1]).toMatchObject({ sessionId: 'fg-session', errorType: 'invalid_request_error' });
  });

  it('桥接路径 529 不压制同一会话 30s 内的 429', () => {
    const events: ProviderUpstreamErrorEvent[] = [];
    setProviderUpstreamErrorBroadcaster((e) => events.push(e));
    let t = 1_000;
    reportProviderUpstreamError({
      agent: 'codex',
      providerId: 'p-529-429',
      sessionId: 'fg-session',
      status: 529,
      bodyText: '{"error":{"type":"overloaded_error"}}',
      now: () => t,
    });
    t += 1_000;
    reportProviderUpstreamError({
      agent: 'codex',
      providerId: 'p-529-429',
      sessionId: 'fg-session',
      status: 429,
      bodyText: '{"error":{"type":"rate_limit_error"}}',
      now: () => t,
    });
    expect(events.map((e) => `${e.status}:${e.code}`)).toEqual([
      '529:RATE_LIMITED',
      '429:RATE_LIMITED',
    ]);
  });

  it('logs sanitized bridge errors and still broadcasts if the logger throws', () => {
    const events: ProviderUpstreamErrorEvent[] = [];
    const logged: Array<{ message: string; ctx?: Record<string, unknown> }> = [];
    setProviderUpstreamErrorBroadcaster((e) => events.push(e));
    let t = 5_000;
    reportProviderUpstreamError({
      agent: 'codex',
      providerId: 'bridge-provider',
      providerName: 'Command Code',
      sessionId: 'codex-session',
      upstreamBase: 'https://api.commandcode.ai/provider/v1?token=leak',
      status: 400,
      bodyText: '{"error":{"type":"invalid_request_error","message":"authorization: Bearer secret-xyz"}}',
      now: () => t,
      logger: {
        warn: (message: string, context?: Record<string, unknown>) => {
          logged.push({ message, ctx: context });
        },
      },
    });
    expect(logged).toHaveLength(1);
    expect(logged[0]?.ctx).toMatchObject({
      agent: 'codex',
      providerId: 'bridge-provider',
      sessionId: 'codex-session',
      upstream: 'https://api.commandcode.ai',
      status: 400,
      code: 'UNKNOWN',
      errorType: 'invalid_request_error',
    });
    expect(String(logged[0]?.ctx?.detail)).not.toContain('secret-xyz');
    expect(String(events[0]?.detail)).not.toContain('secret-xyz');

    t += 31_000;
    reportProviderUpstreamError({
      agent: 'codex',
      providerId: 'bridge-provider',
      providerName: 'Command Code',
      sessionId: 'codex-session',
      status: 400,
      bodyText: '{"error":{"message":"still broadcasts"}}',
      now: () => t,
      logger: {
        warn: () => {
          throw new Error('disk full');
        },
      },
    });
    expect(events).toHaveLength(2);

    t += 31_000;
    reportProviderUpstreamError({
      agent: 'codex',
      providerId: 'bridge-provider',
      providerName: 'Command Code',
      sessionId: 'codex-session',
      outboundSecrets: ['opaque-bridge-secret-888'],
      status: 400,
      bodyText: '{"error":{"message":"Incorrect API key provided: opaque-bridge-prose-555; echoed opaque-bridge-secret-888"}}',
      now: () => t,
      logger: {
        warn: (message: string, context?: Record<string, unknown>) => {
          logged.push({ message, ctx: context });
        },
      },
    });
    expect(logged).toHaveLength(2);
    expect(String(logged[1]?.ctx?.detail ?? '')).not.toContain('opaque-bridge-secret-888');
    expect(String(logged[1]?.ctx?.detail ?? '')).not.toContain('opaque-bridge-prose-555');
    expect(String(events[2]?.detail ?? '')).not.toContain('opaque-bridge-secret-888');
    expect(String(events[2]?.detail ?? '')).not.toContain('opaque-bridge-prose-555');

    t += 31_000;
    const bridgeBoundarySecret = 'BRIDGE_HEADER_OVERRIDE_SECRET_1234567890';
    reportProviderUpstreamError({
      agent: 'codex',
      providerId: 'bridge-provider',
      providerName: 'Command Code',
      sessionId: 'codex-session',
      outboundHeaders: {
        'X-Proxy-Token': bridgeBoundarySecret,
        authorization: 'Bearer refreshed-oauth-token-888',
      },
      status: 400,
      bodyText: `refreshed-oauth-token-888 ${'y'.repeat(460)}${bridgeBoundarySecret}`,
      now: () => t,
      logger: {
        warn: (message: string, context?: Record<string, unknown>) => {
          logged.push({ message, ctx: context });
        },
      },
    });
    expect(logged).toHaveLength(3);
    expect(String(logged[2]?.ctx?.detail ?? '')).not.toContain('refreshed-oauth-token-888');
    expect(String(logged[2]?.ctx?.detail ?? '')).not.toContain('BRIDGE_HEADER_OVERRI');
    expect(String(events[3]?.detail ?? '')).not.toContain('BRIDGE_HEADER_OVERRI');

    t += 31_000;
    reportProviderUpstreamError({
      agent: 'codex',
      providerId: 'bridge-provider',
      providerName: 'Command Code',
      sessionId: 'codex-session',
      outboundHeaders: {
        Cookie: 'sid=opaque-bridge-session-123456; csrf="bridge-csrf-789"',
        Authorization: 'Digest username="u", response="opaque-digest-999", realm="gateway"',
      },
      status: 403,
      bodyText: 'Gateway rejected session opaque-bridge-session-123456 with csrf bridge-csrf-789 and digest opaque-digest-999',
      now: () => t,
      logger: {
        warn: (message: string, context?: Record<string, unknown>) => {
          logged.push({ message, ctx: context });
        },
      },
    });
    expect(logged).toHaveLength(4);
    const bridgeCookieDetail = String(logged[3]?.ctx?.detail ?? '');
    expect(bridgeCookieDetail).not.toContain('opaque-bridge-session-123456');
    expect(bridgeCookieDetail).not.toContain('bridge-csrf-789');
    expect(bridgeCookieDetail).not.toContain('opaque-digest-999');
    expect(bridgeCookieDetail).toContain('Gateway rejected session <redacted>');
    expect(String(events[4]?.detail ?? '')).not.toContain('opaque-bridge-session-123456');

    t += 31_000;
    const bridgeBasicHeader = `Basic ${Buffer.from('opaque-bridge-user-key-123456:x-oauth-basic').toString('base64')}`;
    reportProviderUpstreamError({
      agent: 'codex',
      providerId: 'bridge-provider',
      providerName: 'Command Code',
      sessionId: 'codex-session',
      upstreamBase: 'https://opaque-bridge-url-user-999:x-oauth-basic@relay.example.com',
      requestUrl: '/v1/chat/completions?key=opaque-bridge-query-777&sid=opaque-bridge-sid-321',
      outboundHeaders: {
        'x-cindy-proxy-token': 'opaque-bridge-proxy-888',
        authorization: bridgeBasicHeader,
      },
      status: 403,
      bodyText:
        'Gateway rejected principal opaque-bridge-user-key-123456 url opaque-bridge-url-user-999 query opaque-bridge-query-777 sid opaque-bridge-sid-321 proxy opaque-bridge-proxy-888',
      now: () => t,
      logger: {
        warn: (message: string, context?: Record<string, unknown>) => {
          logged.push({ message, ctx: context });
        },
      },
    });
    expect(logged).toHaveLength(5);
    const bridgeQueryDetail = String(logged[4]?.ctx?.detail ?? '');
    expect(bridgeQueryDetail).not.toContain('opaque-bridge-user-key-123456');
    expect(bridgeQueryDetail).not.toContain('opaque-bridge-url-user-999');
    expect(bridgeQueryDetail).not.toContain('opaque-bridge-query-777');
    expect(bridgeQueryDetail).not.toContain('opaque-bridge-sid-321');
    expect(bridgeQueryDetail).not.toContain('opaque-bridge-proxy-888');
  });
});
