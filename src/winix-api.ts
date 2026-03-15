import crypto from 'crypto';
import https from 'https';

// Pulled from Winix Home v1.0.8 (Android) APK
const COGNITO_USER_POOL_ID = 'us-east-1_Ofd50EosD';
const COGNITO_CLIENT_ID = '14og512b9u20b8vrdm55d8empi';
const COGNITO_CLIENT_SECRET = 'k554d4pvgf2n0chbhgtmbe4q0ul4a9flp3pcl6a47ch6rripvvr';
const COGNITO_REGION = 'us-east-1';

const ACCOUNT_BASE_URL = 'https://us.mobile.winix-iot.com';
const DEVICE_BASE_URL = 'https://us.api.winix-iot.com';

// SRP constants
// https://github.com/amazon-archives/amazon-cognito-identity-js/blob/master/src/AuthenticationHelper.js#L22
const N_HEX =
  'FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1' +
  '29024E088A67CC74020BBEA63B139B22514A08798E3404DD' +
  'EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245' +
  'E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED' +
  'EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D' +
  'C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F' +
  '83655D23DCA3AD961C62F356208552BB9ED529077096966D' +
  '670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B' +
  'E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9' +
  'DE2BCBF6955817183995497CEA956AE515D2261898FA0510' +
  '15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64' +
  'ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7' +
  'ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B' +
  'F12FFA06D98A0864D87602733EC86A64521F2B18177B200C' +
  'BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31' +
  '43DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF';
const G_HEX = '2';
const INFO_BITS = Buffer.from('Caldera Derived Key', 'utf-8');

export enum AirQuality {
  Good = '01',
  Fair = '02',
  Poor = '03',
}

export enum Power {
  Off = '0',
  On = '1',
}

export enum Mode {
  Auto = '01',
  Manual = '02',
}

export enum Airflow {
  Low = '01',
  Medium = '02',
  High = '03',
  Turbo = '05',
  Sleep = '06',
}

export interface WinixDeviceInfo {
  deviceId: string;
  deviceAlias: string;
  mac: string;
  modelName: string;
}

export interface WinixDeviceStatus {
  power: Power;
  mode: Mode;
  airflow: Airflow;
  airQuality: AirQuality;
  airQualityRaw: number;
  plasmawave: string;
  ambientLight: number;
  filterHours: number;
}

// --- SRP helpers ---

const HIGH_HEX_CHARS = new Set(['8', '9', 'A', 'B', 'C', 'D', 'E', 'F', 'a', 'b', 'c', 'd', 'e', 'f']);

function hexToLong(hex: string): bigint {
  return BigInt('0x' + hex);
}

function longToHex(n: bigint): string {
  return n.toString(16);
}

function padHex(value: bigint | string): string {
  let hex = typeof value === 'bigint' ? longToHex(value) : value;
  if (hex.length % 2 === 1) {
    hex = '0' + hex;
  } else if (HIGH_HEX_CHARS.has(hex[0])) {
    hex = '00' + hex;
  }
  return hex;
}

function hashSha256(buf: Buffer): string {
  return crypto.createHash('sha256').update(buf).digest('hex').padStart(64, '0');
}

function hexHash(hexString: string): string {
  return hashSha256(Buffer.from(hexString, 'hex'));
}

function computeHkdf(ikm: Buffer, salt: Buffer): Buffer {
  const prk = crypto.createHmac('sha256', salt).update(ikm).digest();
  const infoBitsUpdate = Buffer.concat([INFO_BITS, Buffer.from([1])]);
  return crypto.createHmac('sha256', prk).update(infoBitsUpdate).digest().subarray(0, 16);
}

function powMod(base: bigint, exp: bigint, mod: bigint): bigint {
  let result = 1n;
  base = base % mod;
  while (exp > 0n) {
    if (exp % 2n === 1n) {
      result = (result * base) % mod;
    }
    exp = exp / 2n;
    base = (base * base) % mod;
  }
  return result;
}

function getSecretHash(username: string): string {
  const message = Buffer.from(username + COGNITO_CLIENT_ID, 'utf-8');
  return crypto.createHmac('sha256', COGNITO_CLIENT_SECRET).update(message).digest('base64');
}

function formatTimestamp(date: Date): string {
  const days = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
  const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  const d = days[date.getUTCDay()];
  const m = months[date.getUTCMonth()];
  const day = date.getUTCDate();
  const h = String(date.getUTCHours()).padStart(2, '0');
  const min = String(date.getUTCMinutes()).padStart(2, '0');
  const s = String(date.getUTCSeconds()).padStart(2, '0');
  const y = date.getUTCFullYear();
  return `${d} ${m} ${day} ${h}:${min}:${s} UTC ${y}`;
}

function decodeJwtPayload(token: string): Record<string, unknown> {
  const parts = token.split('.');
  const payload = Buffer.from(parts[1], 'base64url').toString('utf-8');
  return JSON.parse(payload);
}

function crc32(buf: Buffer): number {
  let crc = 0xFFFFFFFF;
  for (let i = 0; i < buf.length; i++) {
    crc ^= buf[i];
    for (let j = 0; j < 8; j++) {
      crc = (crc >>> 1) ^ (crc & 1 ? 0xEDB88320 : 0);
    }
  }
  return (crc ^ 0xFFFFFFFF) >>> 0;
}

function generateUuid(accessToken: string): string {
  const decoded = decodeJwtPayload(accessToken);
  const sub = decoded['sub'] as string;
  const subBuf = Buffer.from(sub);
  const p1 = crc32(Buffer.concat([Buffer.from('github.com/regaw-leinad/winix-api'), subBuf])).toString(16);
  const p2 = crc32(Buffer.concat([Buffer.from('HGF'), subBuf])).toString(16);
  return `${p1}${p2}`;
}

// --- Cognito API calls via HTTPS ---

interface CognitoResponse {
  ChallengeName?: string;
  ChallengeParameters?: Record<string, string>;
  AuthenticationResult?: {
    AccessToken?: string;
    RefreshToken?: string;
    ExpiresIn?: number;
    IdToken?: string;
  };
}

function cognitoRequest(body: Record<string, unknown>, target: string): Promise<CognitoResponse> {
  return new Promise((resolve, reject) => {
    const payload = JSON.stringify(body);
    const req = https.request({
      hostname: `cognito-idp.${COGNITO_REGION}.amazonaws.com`,
      port: 443,
      path: '/',
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-amz-json-1.1',
        'X-Amz-Target': target,
        'Content-Length': Buffer.byteLength(payload),
      },
    }, (res) => {
      let data = '';
      res.on('data', (chunk) => data += chunk);
      res.on('end', () => {
        if (res.statusCode && res.statusCode >= 400) {
          reject(new Error(`Cognito error ${res.statusCode}: ${data}`));
        } else {
          resolve(JSON.parse(data));
        }
      });
    });
    req.on('error', reject);
    req.write(payload);
    req.end();
  });
}

// --- HTTP helper for Winix API ---

function httpsRequest(url: string, options: {
  method: string;
  headers?: Record<string, string>;
  body?: string;
}): Promise<string> {
  return new Promise((resolve, reject) => {
    const parsedUrl = new URL(url);
    const req = https.request({
      hostname: parsedUrl.hostname,
      port: 443,
      path: parsedUrl.pathname + parsedUrl.search,
      method: options.method,
      headers: options.headers,
    }, (res) => {
      let data = '';
      res.on('data', (chunk) => data += chunk);
      res.on('end', () => resolve(data));
    });
    req.on('error', reject);
    if (options.body) {
      req.write(options.body);
    }
    req.end();
  });
}

// --- Main API class ---

export class WinixApi {
  private accessToken: string | null = null;
  private refreshToken: string | null = null;
  private userId: string | null = null;
  private uuid: string | null = null;
  private expiresAt = 0;

  constructor(
    private readonly email: string,
    private readonly password: string,
  ) {}

  async login(): Promise<void> {
    const bigN = hexToLong(N_HEX);
    const g = hexToLong(G_HEX);
    const k = hexToLong(hexHash('00' + N_HEX + '0' + G_HEX));
    const smallA = hexToLong(crypto.randomBytes(128).toString('hex')) % bigN;
    const bigA = powMod(g, smallA, bigN);

    if (bigA % bigN === 0n) {
      throw new Error('SRP safety check failed: A mod N is zero');
    }

    // Step 1: Initiate SRP auth
    const initResponse = await cognitoRequest({
      ClientId: COGNITO_CLIENT_ID,
      AuthFlow: 'USER_SRP_AUTH',
      AuthParameters: {
        USERNAME: this.email,
        SRP_A: longToHex(bigA),
        SECRET_HASH: getSecretHash(this.email),
      },
    }, 'AWSCognitoIdentityProviderService.InitiateAuth');

    if (initResponse.ChallengeName !== 'PASSWORD_VERIFIER') {
      throw new Error(`Unexpected challenge: ${initResponse.ChallengeName}`);
    }

    const params = initResponse.ChallengeParameters!;
    const userIdForSrp = params['USER_ID_FOR_SRP'];
    const saltHex = params['SALT'];
    const srpBHex = params['SRP_B'];
    const secretBlockB64 = params['SECRET_BLOCK'];

    // Compute SRP signature
    const serverB = hexToLong(srpBHex);
    const salt = hexToLong(saltHex);
    const u = hexToLong(hexHash(padHex(bigA) + padHex(serverB)));

    if (u === 0n) {
      throw new Error('SRP error: u is zero');
    }

    const poolName = COGNITO_USER_POOL_ID.split('_')[1];
    const usernamePasswordHash = hashSha256(
      Buffer.from(`${poolName}${userIdForSrp}:${this.password}`),
    );
    const x = hexToLong(hexHash(padHex(salt) + usernamePasswordHash));
    const gModPowXN = powMod(g, x, bigN);
    const sValue = powMod(serverB - k * gModPowXN, smallA + u * x, bigN);
    const hkdf = computeHkdf(
      Buffer.from(padHex(sValue), 'hex'),
      Buffer.from(padHex(longToHex(u)), 'hex'),
    );

    const timestamp = formatTimestamp(new Date());
    const secretBlockBytes = Buffer.from(secretBlockB64, 'base64');
    const message = Buffer.concat([
      Buffer.from(poolName, 'utf-8'),
      Buffer.from(userIdForSrp, 'utf-8'),
      secretBlockBytes,
      Buffer.from(timestamp, 'utf-8'),
    ]);
    const signature = crypto.createHmac('sha256', hkdf).update(message).digest('base64');

    // Step 2: Respond to challenge
    const challengeResponse = await cognitoRequest({
      ClientId: COGNITO_CLIENT_ID,
      ChallengeName: 'PASSWORD_VERIFIER',
      ChallengeResponses: {
        TIMESTAMP: timestamp,
        USERNAME: userIdForSrp,
        PASSWORD_CLAIM_SECRET_BLOCK: secretBlockB64,
        PASSWORD_CLAIM_SIGNATURE: signature,
        SECRET_HASH: getSecretHash(this.email),
      },
    }, 'AWSCognitoIdentityProviderService.RespondToAuthChallenge');

    if (!challengeResponse.AuthenticationResult?.AccessToken) {
      throw new Error(`Auth failed: ${JSON.stringify(challengeResponse)}`);
    }

    this.accessToken = challengeResponse.AuthenticationResult.AccessToken;
    this.refreshToken = challengeResponse.AuthenticationResult.RefreshToken ?? this.refreshToken;
    this.expiresAt = Date.now() + (challengeResponse.AuthenticationResult.ExpiresIn ?? 3600) * 1000;

    const decoded = decodeJwtPayload(this.accessToken);
    this.userId = decoded['sub'] as string;
    this.uuid = generateUuid(this.accessToken);

    await this.registerUser();
    await this.checkAccessToken();
  }

  async refreshSession(): Promise<void> {
    if (!this.refreshToken || !this.userId) {
      await this.login();
      return;
    }

    try {
      const response = await cognitoRequest({
        ClientId: COGNITO_CLIENT_ID,
        AuthFlow: 'REFRESH_TOKEN',
        AuthParameters: {
          REFRESH_TOKEN: this.refreshToken,
          SECRET_HASH: getSecretHash(this.userId),
        },
      }, 'AWSCognitoIdentityProviderService.InitiateAuth');

      if (!response.AuthenticationResult?.AccessToken) {
        throw new Error('Refresh failed');
      }

      this.accessToken = response.AuthenticationResult.AccessToken;
      this.expiresAt = Date.now() + (response.AuthenticationResult.ExpiresIn ?? 3600) * 1000;
      this.uuid = generateUuid(this.accessToken);

      await this.registerUser();
      await this.checkAccessToken();
    } catch {
      // Refresh token may have expired — full re-login
      await this.login();
    }
  }

  private async registerUser(): Promise<void> {
    const payload = JSON.stringify({
      cognitoClientSecretKey: COGNITO_CLIENT_SECRET,
      accessToken: this.accessToken,
      uuid: this.uuid,
      email: this.email,
      osType: 'android',
      osVersion: '29',
      mobileLang: 'en',
    });

    const response = await httpsRequest(`${ACCOUNT_BASE_URL}/registerUser`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': String(Buffer.byteLength(payload)),
      },
      body: payload,
    });

    const data = JSON.parse(response);
    if (data.resultCode && data.resultCode !== '0') {
      throw new Error(`registerUser failed: ${JSON.stringify(data)}`);
    }
  }

  private async checkAccessToken(): Promise<void> {
    const payload = JSON.stringify({
      cognitoClientSecretKey: COGNITO_CLIENT_SECRET,
      accessToken: this.accessToken,
      uuid: this.uuid,
      osVersion: '29',
      mobileLang: 'en',
    });

    const response = await httpsRequest(`${ACCOUNT_BASE_URL}/checkAccessToken`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': String(Buffer.byteLength(payload)),
      },
      body: payload,
    });

    const data = JSON.parse(response);
    if (data.resultCode && data.resultCode !== '0') {
      throw new Error(`checkAccessToken failed: ${JSON.stringify(data)}`);
    }
  }

  private isExpired(): boolean {
    const buffer = 10 * 60 * 1000; // 10 minute buffer
    return !this.accessToken || this.expiresAt <= (Date.now() - buffer);
  }

  private async ensureAuth(): Promise<void> {
    if (this.isExpired()) {
      if (this.refreshToken && this.userId) {
        await this.refreshSession();
      } else {
        await this.login();
      }
    }
  }

  async getDevices(): Promise<WinixDeviceInfo[]> {
    await this.ensureAuth();

    const payload = JSON.stringify({
      accessToken: this.accessToken,
      uuid: this.uuid,
    });

    const response = await httpsRequest(`${ACCOUNT_BASE_URL}/getDeviceInfoList`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': String(Buffer.byteLength(payload)),
      },
      body: payload,
    });

    const data = JSON.parse(response) as {
      deviceInfoList?: Array<{
        deviceId: string;
        deviceAlias: string;
        mac: string;
        modelName?: string;
      }>;
    };

    if (!data.deviceInfoList) {
      return [];
    }

    return data.deviceInfoList.map((d) => ({
      deviceId: d.deviceId,
      deviceAlias: d.deviceAlias || 'Winix Purifier',
      mac: d.mac,
      modelName: d.modelName || '5510',
    }));
  }

  async getDeviceStatus(deviceId: string): Promise<WinixDeviceStatus> {
    await this.ensureAuth();

    const response = await httpsRequest(
      `${DEVICE_BASE_URL}/common/event/sttus/devices/${deviceId}`,
      { method: 'GET' },
    );

    const data = JSON.parse(response) as {
      headers?: { resultMessage?: string };
      body?: {
        data?: Array<{
          attributes?: Record<string, string>;
        }>;
      };
    };

    const resultMessage = data.headers?.resultMessage ?? '';
    if (resultMessage.toLowerCase().includes('error') || resultMessage.toLowerCase().includes('fail')) {
      throw new Error(`Device status error: ${resultMessage}`);
    }

    const attrs = data.body?.data?.[0]?.attributes ?? {};

    // Handle air quality: S07 can be '01','02','03' or a float like '1.5'
    let airQuality: AirQuality;
    const s07 = attrs['S07'] || '';
    if (s07 === '01' || s07 === '02' || s07 === '03') {
      airQuality = s07 as AirQuality;
    } else {
      const quality = parseFloat(s07);
      if (quality >= 2.1) {
        airQuality = AirQuality.Poor;
      } else if (quality >= 1.1) {
        airQuality = AirQuality.Fair;
      } else {
        airQuality = AirQuality.Good;
      }
    }

    return {
      power: (attrs['A02'] as Power) || Power.Off,
      mode: (attrs['A03'] as Mode) || Mode.Auto,
      airflow: (attrs['A04'] as Airflow) || Airflow.Low,
      airQuality,
      airQualityRaw: parseInt(attrs['S08'] || '0', 10),
      plasmawave: attrs['A07'] || '0',
      ambientLight: parseInt(attrs['S14'] || '0', 10),
      filterHours: parseInt(attrs['A21'] || '0', 10),
    };
  }

  async controlDevice(deviceId: string, attribute: string, value: string): Promise<void> {
    await this.ensureAuth();

    const response = await httpsRequest(
      `${DEVICE_BASE_URL}/common/control/devices/${deviceId}/A211/${attribute}:${value}`,
      { method: 'GET' },
    );

    const data = JSON.parse(response) as {
      headers?: { resultMessage?: string };
    };

    const resultMessage = data.headers?.resultMessage ?? '';
    if (resultMessage.toLowerCase().includes('error') || resultMessage.toLowerCase().includes('fail')) {
      throw new Error(`Control error: ${resultMessage}`);
    }
  }

  async setPower(deviceId: string, on: boolean): Promise<void> {
    await this.controlDevice(deviceId, 'A02', on ? '1' : '0');
  }

  async setMode(deviceId: string, mode: Mode): Promise<void> {
    await this.controlDevice(deviceId, 'A03', mode);
  }

  async setAirflow(deviceId: string, airflow: Airflow): Promise<void> {
    await this.controlDevice(deviceId, 'A04', airflow);
  }
}
