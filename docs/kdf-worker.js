// Runs Argon2id off the main thread so the page doesn't freeze while a password is stretched.
importScripts('vendor/argon2.umd.min.js');

self.onmessage = async (e) => {
  const { id, password, salt, t, m, p } = e.data;
  try {
    const key = await self.hashwasm.argon2id({
      password, salt, parallelism: p, iterations: t, memorySize: m, hashLength: 32, outputType: 'binary',
    });
    self.postMessage({ id, key }, [key.buffer]);
  } catch (err) {
    self.postMessage({
      id,
      error: 'Argon2id failed: ' + ((err && err.message) || err) +
        '. Your device may not have enough memory; try the Light setting.',
    });
  }
};
