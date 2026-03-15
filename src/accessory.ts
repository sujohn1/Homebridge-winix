import { PlatformAccessory, Service, CharacteristicValue } from 'homebridge';

import { WinixPlatform } from './platform';
import {
  WinixApi,
  WinixDeviceStatus,
  WinixDeviceInfo,
  AirQuality,
  Power,
  Mode,
  Airflow,
} from './winix-api';

const POLL_INTERVAL_MS = 30_000;

export class WinixPurifierAccessory {
  private readonly purifierService: Service;
  private readonly airQualityService: Service;
  private readonly filterService: Service;
  private readonly informationService: Service;

  private readonly deviceId: string;
  private cachedStatus: WinixDeviceStatus | null = null;
  private lastPoll = 0;

  constructor(
    private readonly platform: WinixPlatform,
    private readonly accessory: PlatformAccessory,
    private readonly api: WinixApi,
  ) {
    const device: WinixDeviceInfo = accessory.context.device;
    this.deviceId = device.deviceId;

    // Accessory Information
    this.informationService = this.accessory.getService(
      this.platform.Service.AccessoryInformation,
    )!;
    this.informationService
      .setCharacteristic(this.platform.Characteristic.Manufacturer, 'Winix')
      .setCharacteristic(this.platform.Characteristic.Model, device.modelName || 'C545')
      .setCharacteristic(this.platform.Characteristic.SerialNumber, device.mac);

    // Air Purifier Service
    this.purifierService = this.accessory.getService(this.platform.Service.AirPurifier)
      || this.accessory.addService(this.platform.Service.AirPurifier, device.deviceAlias);

    this.purifierService.getCharacteristic(this.platform.Characteristic.Active)
      .onGet(this.getActive.bind(this))
      .onSet(this.setActive.bind(this));

    this.purifierService.getCharacteristic(this.platform.Characteristic.CurrentAirPurifierState)
      .onGet(this.getCurrentState.bind(this));

    this.purifierService.getCharacteristic(this.platform.Characteristic.TargetAirPurifierState)
      .onGet(this.getTargetState.bind(this))
      .onSet(this.setTargetState.bind(this));

    this.purifierService.getCharacteristic(this.platform.Characteristic.RotationSpeed)
      .setProps({ minValue: 0, maxValue: 100, minStep: 25 })
      .onGet(this.getRotationSpeed.bind(this))
      .onSet(this.setRotationSpeed.bind(this));

    // Air Quality Sensor Service
    this.airQualityService = this.accessory.getService(this.platform.Service.AirQualitySensor)
      || this.accessory.addService(this.platform.Service.AirQualitySensor, `${device.deviceAlias} Air Quality`);

    this.airQualityService.getCharacteristic(this.platform.Characteristic.AirQuality)
      .onGet(this.getAirQuality.bind(this));

    this.airQualityService.getCharacteristic(this.platform.Characteristic.PM2_5Density)
      .onGet(this.getPM25Density.bind(this));

    // Filter Maintenance Service
    this.filterService = this.accessory.getService(this.platform.Service.FilterMaintenance)
      || this.accessory.addService(this.platform.Service.FilterMaintenance, `${device.deviceAlias} Filter`);

    this.filterService.getCharacteristic(this.platform.Characteristic.FilterChangeIndication)
      .onGet(this.getFilterChangeIndication.bind(this));

    this.filterService.getCharacteristic(this.platform.Characteristic.FilterLifeLevel)
      .onGet(this.getFilterLifeLevel.bind(this));

    // Link services
    this.purifierService.addLinkedService(this.airQualityService);
    this.purifierService.addLinkedService(this.filterService);

    // Start background polling
    this.pollStatus();
    setInterval(() => this.pollStatus(), POLL_INTERVAL_MS);
  }

  private async getStatus(): Promise<WinixDeviceStatus> {
    const now = Date.now();
    if (this.cachedStatus && (now - this.lastPoll) < POLL_INTERVAL_MS) {
      return this.cachedStatus;
    }

    try {
      this.cachedStatus = await this.api.getDeviceStatus(this.deviceId);
      this.lastPoll = Date.now();
    } catch (error) {
      this.platform.log.error('Failed to get device status:', (error as Error).message);
      try {
        await this.api.refreshSession();
        this.cachedStatus = await this.api.getDeviceStatus(this.deviceId);
        this.lastPoll = Date.now();
      } catch (retryError) {
        this.platform.log.error('Retry after refresh failed:', (retryError as Error).message);
        if (this.cachedStatus) {
          return this.cachedStatus;
        }
        throw retryError;
      }
    }

    return this.cachedStatus!;
  }

  private async pollStatus(): Promise<void> {
    try {
      const status = await this.getStatus();
      this.updateCharacteristics(status);
    } catch (error) {
      this.platform.log.debug('Poll failed:', (error as Error).message);
    }
  }

  private updateCharacteristics(status: WinixDeviceStatus): void {
    const isActive = status.power === Power.On;

    this.purifierService.updateCharacteristic(
      this.platform.Characteristic.Active,
      isActive ? 1 : 0,
    );

    this.purifierService.updateCharacteristic(
      this.platform.Characteristic.CurrentAirPurifierState,
      isActive ? 2 : 0, // PURIFYING_AIR : INACTIVE
    );

    this.airQualityService.updateCharacteristic(
      this.platform.Characteristic.AirQuality,
      this.mapAirQuality(status.airQuality),
    );

    this.airQualityService.updateCharacteristic(
      this.platform.Characteristic.PM2_5Density,
      status.airQualityRaw,
    );
  }

  // --- Active (Power) ---

  async getActive(): Promise<CharacteristicValue> {
    const status = await this.getStatus();
    return status.power === Power.On ? 1 : 0;
  }

  async setActive(value: CharacteristicValue): Promise<void> {
    const on = value as number === 1;
    this.platform.log.info(`Setting power ${on ? 'on' : 'off'}`);
    await this.api.setPower(this.deviceId, on);
  }

  // --- Current Air Purifier State ---

  async getCurrentState(): Promise<CharacteristicValue> {
    const status = await this.getStatus();
    if (status.power === Power.Off) {
      return 0; // INACTIVE
    }
    return 2; // PURIFYING_AIR
  }

  // --- Target Air Purifier State ---

  async getTargetState(): Promise<CharacteristicValue> {
    const status = await this.getStatus();
    return status.mode === Mode.Auto ? 1 : 0; // AUTO : MANUAL
  }

  async setTargetState(value: CharacteristicValue): Promise<void> {
    const mode = value as number === 1 ? Mode.Auto : Mode.Manual;
    this.platform.log.info(`Setting mode to ${mode === Mode.Auto ? 'auto' : 'manual'}`);
    await this.api.setMode(this.deviceId, mode);
  }

  // --- Rotation Speed (Airflow) ---

  async getRotationSpeed(): Promise<CharacteristicValue> {
    const status = await this.getStatus();
    return this.airflowToSpeed(status.airflow);
  }

  async setRotationSpeed(value: CharacteristicValue): Promise<void> {
    const speed = value as number;
    const airflow = this.speedToAirflow(speed);
    this.platform.log.info(`Setting airflow to ${airflow} (speed: ${speed})`);
    await this.api.setAirflow(this.deviceId, airflow);
  }

  // --- Air Quality Sensor ---

  async getAirQuality(): Promise<CharacteristicValue> {
    const status = await this.getStatus();
    return this.mapAirQuality(status.airQuality);
  }

  async getPM25Density(): Promise<CharacteristicValue> {
    const status = await this.getStatus();
    return status.airQualityRaw;
  }

  // --- Filter Maintenance ---

  async getFilterChangeIndication(): Promise<CharacteristicValue> {
    const status = await this.getStatus();
    // Winix recommends filter replacement every ~6480 hours (9 months)
    const maxFilterHours = 6480;
    const remaining = Math.max(0, maxFilterHours - status.filterHours);
    const percentRemaining = (remaining / maxFilterHours) * 100;
    // Alert when below 10%
    return percentRemaining < 10 ? 1 : 0; // CHANGE_FILTER : FILTER_OK
  }

  async getFilterLifeLevel(): Promise<CharacteristicValue> {
    const status = await this.getStatus();
    const maxFilterHours = 6480;
    const remaining = Math.max(0, maxFilterHours - status.filterHours);
    return Math.round((remaining / maxFilterHours) * 100);
  }

  // --- Helpers ---

  private mapAirQuality(quality: AirQuality): number {
    switch (quality) {
      case AirQuality.Good:
        return 1; // EXCELLENT
      case AirQuality.Fair:
        return 3; // FAIR
      case AirQuality.Poor:
        return 5; // POOR
      default:
        return 0; // UNKNOWN
    }
  }

  private airflowToSpeed(airflow: Airflow): number {
    switch (airflow) {
      case Airflow.Sleep: return 0;
      case Airflow.Low: return 25;
      case Airflow.Medium: return 50;
      case Airflow.High: return 75;
      case Airflow.Turbo: return 100;
      default: return 50;
    }
  }

  private speedToAirflow(speed: number): Airflow {
    if (speed <= 0) {
      return Airflow.Sleep;
    }
    if (speed <= 25) {
      return Airflow.Low;
    }
    if (speed <= 50) {
      return Airflow.Medium;
    }
    if (speed <= 75) {
      return Airflow.High;
    }
    return Airflow.Turbo;
  }
}
