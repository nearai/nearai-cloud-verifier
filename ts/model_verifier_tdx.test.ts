import * as assert from 'node:assert/strict';
import { test } from 'node:test';
import dcap from '@phala/dcap-qvl';
import { checkTdxQuote } from './model_verifier';

const attestation = {
  intel_quote: Buffer.alloc(16, 1).toString('hex'),
  signing_address: '',
  signing_algo: 'ecdsa',
  info: { tcb_info: '' },
};

for (const [status, verified] of [
  ['UpToDate', true],
  ['OutOfDate', true],
  ['ConfigurationNeeded', false],
] as const) {
  test(`checkTdxQuote preserves report bytes and applies the ${status} policy`, async (t) => {
    const reportData = Buffer.alloc(64, 2);
    const mrConfigId = Buffer.alloc(48, 3);
    const verify = t.mock.method(dcap, 'getCollateralAndVerify', async () => ({
      status,
      advisory_ids: [],
      report: { asTd10: () => ({ reportData, mrConfigId }) },
    }));

    const { quote } = await checkTdxQuote(attestation);

    assert.deepEqual(verify.mock.calls[0].arguments, [
      Buffer.from(attestation.intel_quote, 'hex'),
      dcap.INTEL_PCS_URL,
    ]);
    assert.equal(quote.verified, verified);
    assert.equal(quote.body.reportdata, reportData.toString('hex'));
    assert.equal(quote.body.mrconfig, mrConfigId.toString('hex'));
  });
}

test('checkTdxQuote propagates QE identity verification failures', async (t) => {
  const failure = new Error('Invalid QE identity');
  t.mock.method(dcap, 'getCollateralAndVerify', async () => {
    throw failure;
  });

  await assert.rejects(checkTdxQuote(attestation), failure);
});

test('checkTdxQuote rejects a verified report without TDX measurements', async (t) => {
  t.mock.method(dcap, 'getCollateralAndVerify', async () => ({
    status: 'UpToDate',
    report: { asTd10: () => null },
  }));

  await assert.rejects(checkTdxQuote(attestation), /Expected a TDX report/);
});
