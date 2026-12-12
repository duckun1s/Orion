const createOrionSDK = (configuration = {}) => {
  const options = typeof configuration === "string"
    ? { baseUrl: configuration }
    : configuration || {};
  const { baseUrl = "http://127.0.0.1:8080", apiToken } = options;
  const request = async (path, options = {}) => {
    const headers = { "content-type": "application/json", ...options.headers };
    if (apiToken) headers.Authorization = `Bearer ${apiToken}`;
    const response = await fetch(`${baseUrl}${path}`, {
      ...options,
      headers,
    });
    const body = await response.json();
    if (!response.ok) throw new Error(body.error || `HTTP ${response.status}`);
    return body;
  };
  return {
    createWallet: () => request("/wallet/new", { method: "POST" }),
    getBalance: (address) => request(`/balance/${encodeURIComponent(address)}`),
    getLatestBlock: () => request("/block/latest"),
    getBlockByHeight: (height) => request(`/block/${encodeURIComponent(height)}`),
    getBlockByHash: (hash) => request(`/block/hash/${encodeURIComponent(hash)}`),
    getTransaction: (hash) => request(`/tx/${encodeURIComponent(hash)}`),
    getAddressTransactions: (address, limit = 100) =>
      request(`/address/${encodeURIComponent(address)}/txs?limit=${encodeURIComponent(limit)}`),
    sendTransaction: (data) => request("/transaction/send", {
      method: "POST", body: JSON.stringify(data),
    }),
    getStatus: () => request("/status"),
    getLivePeers: () => request("/peers"),
    getLiveFeed: () => request("/feed"),
    getWork: (miner_address) => request(`/work?miner_address=${encodeURIComponent(miner_address)}`),
    submitWork: (data) => request("/work/submit", {
      method: "POST", body: JSON.stringify(data),
    }),
  };
};
if (typeof module !== "undefined") module.exports = createOrionSDK;
if (typeof window !== "undefined") window.createOrionSDK = createOrionSDK;
