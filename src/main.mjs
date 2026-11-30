import { Actor, log } from 'apify';
import { runCleanHarActor } from './runner.mjs';

await Actor.main(async () => {
  const input = (await Actor.getInput()) || {};
  const charging = Actor.getChargingManager();
  const usesPpe = charging.getPricingInfo().isPayPerEvent;
  const { summary } = await runCleanHarActor(input, {
    log,
    canCharge: (eventName) => !usesPpe || charging.calculateMaxEventChargeCountWithinLimit(eventName) >= 1,
    charge: ({ eventName, count }) => usesPpe
      ? Actor.charge({ eventName, count })
      : { chargedCount: count },
    pushData: (item) => Actor.pushData(item),
    setValue: (key, value, opts) => Actor.setValue(key, value, opts),
  });
  log.info('CleanHAR Actor finished', summary);
});
