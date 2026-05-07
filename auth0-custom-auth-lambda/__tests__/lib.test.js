'use strict';

// lib.js initialises the jwksClient at module load time, so we must:
//   1. declare the mocks at the top (jest.mock is hoisted)
//   2. set mockReturnValue BEFORE requiring ../lib in each beforeEach
jest.mock('jwks-rsa');
jest.mock('jsonwebtoken');

// Decoded JWT header that includes a kid
const DECODED_TOKEN = {
    header: { kid: 'key-id-1' },
    payload: { sub: 'user-123', scope: 'openid email' },
};

let authenticate;
let jwt;
let getSigningKeyMock;

beforeEach(() => {
    // Reset module registry so lib.js is re-evaluated with fresh mocks each test
    jest.resetModules();

    // Configure jwks-rsa mock return value BEFORE lib.js is required
    // (lib.js calls jwksClient({...}) at the module level to create `client`)
    getSigningKeyMock = jest.fn((kid, cb) => cb(null, { publicKey: 'PUBLIC_KEY' }));
    const jwksRsa = require('jwks-rsa');
    jwksRsa.mockReturnValue({ getSigningKey: getSigningKeyMock });

    // Now require lib.js — it will call the mocked jwksClient and get the object above
    jwt = require('jsonwebtoken');
    jwt.decode.mockReturnValue(DECODED_TOKEN);
    jwt.verify.mockReturnValue(DECODED_TOKEN.payload);

    authenticate = require('../lib').authenticate;

    jest.spyOn(console, 'log').mockImplementation(() => {});
});

afterEach(() => {
    jest.restoreAllMocks();
});

// Build a minimal valid TOKEN-type event
const makeParams = (overrides = {}) => ({
    type: 'TOKEN',
    authorizationToken: 'Bearer my.jwt.token',
    methodArn: 'arn:aws:execute-api:us-east-1:123:api/stage/GET/resource',
    ...overrides,
});

// ---------------------------------------------------------------------------
// Change 3: sensitive token logging removed
// ---------------------------------------------------------------------------
describe('authenticate — Change 3: no raw params logging', () => {
    test('does not call console.log with the raw params object', async () => {
        const params = makeParams();
        await authenticate(params);
        expect(console.log).not.toHaveBeenCalledWith(params);
    });
});

// ---------------------------------------------------------------------------
// getToken validation (synchronous throws, tested via authenticate)
// ---------------------------------------------------------------------------
describe('authenticate — token extraction', () => {
    test('throws if event.type is not TOKEN', () => {
        expect(() => authenticate(makeParams({ type: 'REQUEST' }))).toThrow(
            'Expected "event.type" parameter to have value "TOKEN"'
        );
    });

    test('throws if event.type is missing', () => {
        expect(() => authenticate(makeParams({ type: undefined }))).toThrow(
            'Expected "event.type" parameter to have value "TOKEN"'
        );
    });

    test('throws if authorizationToken is missing', () => {
        expect(() => authenticate(makeParams({ authorizationToken: undefined }))).toThrow(
            'Expected "event.authorizationToken" parameter to be set'
        );
    });

    test('throws if token does not match Bearer scheme', () => {
        expect(() =>
            authenticate(makeParams({ authorizationToken: 'Basic dXNlcjpwYXNz' }))
        ).toThrow(/does not match "Bearer \.\*"/);
    });

    test('throws if jwt.decode returns no kid', () => {
        jwt.decode.mockReturnValueOnce({ header: {} });
        expect(() => authenticate(makeParams())).toThrow('invalid token');
    });
});

// ---------------------------------------------------------------------------
// authenticate success path (async, uses the Promise chain)
// ---------------------------------------------------------------------------
describe('authenticate — success path', () => {
    test('returns principalId, policyDocument, and scope on a valid token', async () => {
        const params = makeParams();
        const result = await authenticate(params);

        expect(result.principalId).toBe('user-123');
        expect(result.policyDocument).toEqual({
            Version: '2012-10-17',
            Statement: [{
                Action: 'execute-api:Invoke',
                Effect: 'Allow',
                Resource: params.methodArn,
            }],
        });
        expect(result.context).toEqual({ scope: 'openid email' });
    });

    test('calls jwt.verify with the signing key and configured options', async () => {
        await authenticate(makeParams());

        expect(jwt.verify).toHaveBeenCalledWith(
            'my.jwt.token',
            'PUBLIC_KEY',
            expect.objectContaining({
                audience: process.env.AUDIENCE,
                issuer: process.env.TOKEN_ISSUER,
            })
        );
    });
});
