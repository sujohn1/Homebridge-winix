import {
  API,
  DynamicPlatformPlugin,
  Logger,
  PlatformAccessory,
  PlatformConfig,
  Service,
  Characteristic,
} from 'homebridge';

import { PLATFORM_NAME, PLUGIN_NAME } from './settings';
import { WinixApi } from './winix-api';
import { WinixPurifierAccessory } from './accessory';

export class WinixPlatform implements DynamicPlatformPlugin {
  public readonly Service: typeof Service;
  public readonly Characteristic: typeof Characteristic;

  private readonly accessories: PlatformAccessory[] = [];
  private readonly api: WinixApi;

  constructor(
    public readonly log: Logger,
    public readonly config: PlatformConfig,
    public readonly homebridgeApi: API,
  ) {
    this.Service = this.homebridgeApi.hap.Service;
    this.Characteristic = this.homebridgeApi.hap.Characteristic;

    this.api = new WinixApi(config.email, config.password);

    this.homebridgeApi.on('didFinishLaunching', () => {
      this.discoverDevices();
    });
  }

  configureAccessory(accessory: PlatformAccessory): void {
    this.log.info('Loading accessory from cache:', accessory.displayName);
    this.accessories.push(accessory);
  }

  private async discoverDevices(): Promise<void> {
    try {
      await this.api.login();
      this.log.info('Successfully authenticated with Winix');
    } catch (error) {
      this.log.error('Failed to authenticate with Winix:', (error as Error).message);
      return;
    }

    let devices;
    try {
      devices = await this.api.getDevices();
      this.log.info(`Discovered ${devices.length} Winix device(s)`);
    } catch (error) {
      this.log.error('Failed to discover devices:', (error as Error).message);
      return;
    }

    for (const device of devices) {
      const uuid = this.homebridgeApi.hap.uuid.generate(device.deviceId);
      const existingAccessory = this.accessories.find(a => a.UUID === uuid);

      if (existingAccessory) {
        this.log.info('Restoring existing accessory from cache:', existingAccessory.displayName);
        existingAccessory.context.device = device;
        new WinixPurifierAccessory(this, existingAccessory, this.api);
      } else {
        this.log.info('Adding new accessory:', device.deviceAlias);
        const accessory = new this.homebridgeApi.platformAccessory(
          device.deviceAlias,
          uuid,
        );
        accessory.context.device = device;
        new WinixPurifierAccessory(this, accessory, this.api);
        this.homebridgeApi.registerPlatformAccessories(PLUGIN_NAME, PLATFORM_NAME, [accessory]);
      }
    }

    // Remove stale accessories
    const activeUUIDs = new Set(
      devices.map(d => this.homebridgeApi.hap.uuid.generate(d.deviceId)),
    );
    for (const accessory of this.accessories) {
      if (!activeUUIDs.has(accessory.UUID)) {
        this.log.info('Removing stale accessory:', accessory.displayName);
        this.homebridgeApi.unregisterPlatformAccessories(PLUGIN_NAME, PLATFORM_NAME, [accessory]);
      }
    }
  }
}
