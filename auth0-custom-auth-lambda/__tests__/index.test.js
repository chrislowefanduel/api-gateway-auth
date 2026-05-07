'use strict';

jest.mock('../lib');

const lib = require('../lib');

// Re-require index fresh for each test to avoid module-level state carrying over
// between test files, while still sharing the same mock.
let handler;
beforeEach(() => {
    jest.resetModules();
    jest.mock('../lib');
    handler = require('../index').handler;
});

describe('index.handler — Change 2: no module-level state', () => {
    test('returns the value resolved by lib.authenticate', async () => {
        const lib = require('../lib');
        lib.authenticate.mockResolvedValue({ principalId: 'user1', policyDocument: {} });

        const result = await handler({ authorizationToken: 'Bearer tok' }, {}, () => {});

        expect(result).toEqual({ principalId: 'user1', policyDocument: {} });
    });

    test('calls context.fail("Unauthorized") when lib.authenticate throws', async () => {
        const lib = require('../lib');
        lib.authenticate.mockRejectedValue(new Error('bad token'));

        const failSpy = jest.fn();
        await handler({}, { fail: failSpy }, () => {});

        expect(failSpy).toHaveBeenCalledWith('Unauthorized');
    });

    test('second invocation returns its own result, not stale data from the first', async () => {
        const lib = require('../lib');

        lib.authenticate.mockResolvedValueOnce({ principalId: 'first' });
        const first = await handler({}, {}, () => {});
        expect(first.principalId).toBe('first');

        lib.authenticate.mockResolvedValueOnce({ principalId: 'second' });
        const second = await handler({}, {}, () => {});
        expect(second.principalId).toBe('second');
    });

    test('error in first invocation does not affect the second', async () => {
        const lib = require('../lib');

        lib.authenticate.mockRejectedValueOnce(new Error('first fails'));
        const failSpy = jest.fn();
        await handler({}, { fail: failSpy }, () => {});
        expect(failSpy).toHaveBeenCalledWith('Unauthorized');

        lib.authenticate.mockResolvedValueOnce({ principalId: 'recovered' });
        const second = await handler({}, { fail: jest.fn() }, () => {});
        expect(second.principalId).toBe('recovered');
    });
});
