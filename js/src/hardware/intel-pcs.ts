import dcap, { type Quote } from '@phala/dcap-qvl';
import { Buffer } from 'buffer';
import {
  fetchMaterial,
  retryVerification,
  type VerificationDeadline,
  verificationDeadline,
} from '../transport/verification';
import type { IntelPcsResponse, IntelTdxCollateral } from '../types/collateral';
import {
  checkPckTcb,
  decodeIntelCollateral,
  encryptedPpid,
} from './intel-collateral';

const INTEL_ROOT_CRL =
  'https://certificates.trustedservices.intel.com/IntelSGXRootCA.der';

function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('hex').toUpperCase();
}

function pckLookup(quote: Quote) {
  const { ppid, cpuSvn, pceSvn, pceId } = encryptedPpid(quote);
  return new URLSearchParams({
    qeid: hex(quote.header.userData.subarray(0, 16)),
    encrypted_ppid: hex(ppid),
    cpusvn: hex(cpuSvn),
    pcesvn: hex(pceSvn),
    pceid: hex(pceId),
  });
}

function certificateParams(pck: IntelPcsResponse) {
  const [leaf] = dcap.utils.extractCerts(Buffer.from(pck.body));
  if (!leaf) throw new Error('Missing PCK certificate');
  // DCAP 0.7.5 exports getCertIssuer but omits it from its declarations.
  const { getCertIssuer } = dcap.utils as typeof dcap.utils & {
    getCertIssuer(cert: Buffer): string;
  };
  return {
    ca: getCertIssuer(leaf).includes('Platform') ? 'platform' : 'processor',
    fmspc: dcap.utils.getFmspc(dcap.utils.getIntelExtension(leaf)),
  };
}

async function get(
  url: string,
  deadline: VerificationDeadline,
  ...names: string[]
): Promise<IntelPcsResponse> {
  const response = await retryVerification(
    (signal) => fetchMaterial(url, signal, { redirect: 'error' }),
    { deadline },
  );
  if (response.status !== 200)
    throw new Error(`Intel PCS returned HTTP ${response.status}`);
  // Archive only the PCS metadata needed for verification, never proxy cookies.
  const headers: Record<string, string> = {};
  for (const name of names) {
    const value = response.headers.get(name);
    if (value !== null) headers[name] = value;
  }
  return { body: response.body, headers };
}

async function rootCrl(
  base: string,
  sgx: string,
  deadline: VerificationDeadline,
) {
  if (base !== dcap.INTEL_PCS_URL) {
    try {
      return (await get(`${sgx}/rootcacrl`, deadline)).body;
    } catch (error) {
      if (deadline.signal.aborted) throw error;
    }
  }
  return (await get(INTEL_ROOT_CRL, deadline)).body;
}

/** DCAP's getCollateral reserializes signed JSON and discards the original PCS responses. */
export async function downloadIntelCollateral(pccsUrl: string, quote: Quote) {
  const deadline = verificationDeadline();
  const base = pccsUrl
    .replace(/\/+$/, '')
    .replace(/\/(?:sgx|tdx)\/certification\/v4$/, '');
  const sgx = `${base}/sgx/certification/v4`;
  const tee = quote.header.isSgx() ? sgx : `${base}/tdx/certification/v4`;
  const { certType } = quote.authData.intoV3().certificationData;
  const pckCertificate =
    certType === dcap.constants.PCK_CERT_CHAIN
      ? undefined
      : await get(
          `${sgx}/pckcert?${pckLookup(quote)}`,
          deadline,
          'sgx-pck-certificate-issuer-chain',
          'sgx-tcbm',
        );
  if (pckCertificate) checkPckTcb(pckCertificate, quote);
  const { ca, fmspc } = pckCertificate
    ? certificateParams(pckCertificate)
    : { ca: dcap.intel.getCa(quote), fmspc: dcap.intel.getFmspc(quote) };
  const raw: IntelTdxCollateral = {
    ...(pckCertificate && { pckCertificate }),
    pckCrl: await get(
      `${sgx}/pckcrl?ca=${ca}&encoding=der`,
      deadline,
      'sgx-pck-crl-issuer-chain',
    ),
    tcbInfo: await get(
      `${tee}/tcb?fmspc=${hex(fmspc)}`,
      deadline,
      'sgx-tcb-info-issuer-chain',
      'tcb-info-issuer-chain',
    ),
    qeIdentity: await get(
      `${tee}/qe/identity?update=standard`,
      deadline,
      'sgx-enclave-identity-issuer-chain',
    ),
    rootCaCrl: await rootCrl(base, sgx, deadline),
  };
  return { raw, decoded: decodeIntelCollateral(raw, quote) };
}
