import {
  CognitoUserPool,
  CognitoUser,
  AuthenticationDetails,
  CognitoUserSession,
  CognitoRefreshToken,
} from 'amazon-cognito-identity-js';
import https from 'https';

const COGNITO_USER_POOL_ID = 'us-east-1_Ofd50EosD';
const COGNITO_CLIENT_ID = '14og512b9u20b8vrdm55d8empi';

const ACCOUNT_BASE_URL = 'https://us.mobile.winix-iot.com';
const DEVICE_BASE_URL = 'https://us.api.winix-iot.com';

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

interface ApiResponse {
  resultCode: string;
  resultMessage: string;
  [key: string]: unknown;
}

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

export class WinixApi {
  private accessToken: string | null = null;
  private refreshToken: string | null = null;
  private cognitoUser: CognitoUser | null = null;

  constructor(
    private readonly email: string,
    private readonly password: string,
  ) {}

  async login(): Promise<void> {
    const userPool = new CognitoUserPool({
      UserPoolId: COGNITO_USER_POOL_ID,
      ClientId: COGNITO_CLIENT_ID,
    });

    this.cognitoUser = new CognitoUser({
      Username: this.email,
      Pool: userPool,
    });

    const authDetails = new AuthenticationDetails({
      Username: this.email,
      Password: this.password,
    });

    const session = await new Promise<CognitoUserSession>((resolve, reject) => {
      this.cognitoUser!.authenticateUser(authDetails, {
        onSuccess: resolve,
        onFailure: reject,
      });
    });

    this.accessToken = session.getAccessToken().getJwtToken();
    this.refreshToken = session.getRefreshToken().getToken();

    await this.registerUser();
  }

  async refreshSession(): Promise<void> {
    if (!this.cognitoUser || !this.refreshToken) {
      await this.login();
      return;
    }

    const token = new CognitoRefreshToken({ RefreshToken: this.refreshToken });
    const session = await new Promise<CognitoUserSession>((resolve, reject) => {
      this.cognitoUser!.refreshSession(token, (err, result) => {
        if (err) {
          reject(err);
        } else {
          resolve(result);
        }
      });
    });

    this.accessToken = session.getAccessToken().getJwtToken();
  }

  private async registerUser(): Promise<void> {
    const body = new URLSearchParams({
      cognitoClientSecretKey: this.accessToken!,
      accessToken: this.accessToken!,
      uuid: 'homebridge-winix-5502',
      osVersion: '14.0',
      mobileLang: 'en',
      email: this.email,
      osType: 'ios',
    });

    await httpsRequest(`${ACCOUNT_BASE_URL}/registerUser`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
    });
  }

  private async ensureAuth(): Promise<void> {
    if (!this.accessToken) {
      await this.login();
    }
  }

  async getDevices(): Promise<WinixDeviceInfo[]> {
    await this.ensureAuth();

    const body = new URLSearchParams({
      accessToken: this.accessToken!,
      uuid: 'homebridge-winix-5502',
    });

    const response = await httpsRequest(`${ACCOUNT_BASE_URL}/getDeviceInfoList`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
    });

    const data = JSON.parse(response) as ApiResponse & {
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
      modelName: d.modelName || 'C545',
    }));
  }

  async getDeviceStatus(deviceId: string): Promise<WinixDeviceStatus> {
    await this.ensureAuth();

    const response = await httpsRequest(
      `${DEVICE_BASE_URL}/common/event/sttus/devices/${deviceId}`,
      { method: 'GET' },
    );

    const data = JSON.parse(response) as {
      body?: {
        data?: Array<{
          attributes?: Record<string, string>;
        }>;
      };
    };

    const attrs = data.body?.data?.[0]?.attributes ?? {};

    return {
      power: (attrs['A02'] as Power) || Power.Off,
      mode: (attrs['A03'] as Mode) || Mode.Auto,
      airflow: (attrs['A04'] as Airflow) || Airflow.Low,
      airQuality: (attrs['S07'] as AirQuality) || AirQuality.Good,
      airQualityRaw: parseInt(attrs['S08'] || '0', 10),
      plasmawave: attrs['A07'] || '0',
      ambientLight: parseInt(attrs['S14'] || '0', 10),
      filterHours: parseInt(attrs['A21'] || '0', 10),
    };
  }

  async controlDevice(deviceId: string, attribute: string, value: string): Promise<void> {
    await this.ensureAuth();

    await httpsRequest(
      `${DEVICE_BASE_URL}/common/control/devices/${deviceId}/A211/${attribute}:${value}`,
      { method: 'GET' },
    );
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
