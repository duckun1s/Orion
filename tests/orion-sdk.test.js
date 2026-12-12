const assert = require("node:assert/strict");
const { test } = require("node:test");
const createOrionSDK = require("../orion-sdk.js");

test("SDK sends its bearer token and returns the address-only wallet response", async () => {
  const originalFetch = global.fetch;
  const requests = [];
  global.fetch = async (url, options) => {
    requests.push({ url, options });
    return {
      ok: true,
      json: async () => ({ address: "orn1publicaddress" }),
    };
  };

  try {
    const sdk = createOrionSDK({ apiToken: "test-api-token" });
    const wallet = await sdk.createWallet();
    assert.deepEqual(wallet, { address: "orn1publicaddress" });
    assert.equal(
      requests[0].options.headers.Authorization,
      "Bearer test-api-token",
    );
    assert.equal(requests[0].url, "http://127.0.0.1:8080/wallet/new");
  } finally {
    global.fetch = originalFetch;
  }
});

test("SDK preserves custom base URL string configuration", async () => {
  const originalFetch = global.fetch;
  let requestedUrl;
  global.fetch = async (url) => {
    requestedUrl = url;
    return { ok: true, json: async () => ({ height: 7 }) };
  };

  try {
    await createOrionSDK("http://127.0.0.1:9090").getStatus();
    assert.equal(requestedUrl, "http://127.0.0.1:9090/status");
  } finally {
    global.fetch = originalFetch;
  }
});
