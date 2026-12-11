const createOrionSDK = (base = "http://127.0.0.1:8080") => {
  const request = async (path, options = {}) => {
    const response = await fetch(`${base}${path}`, {
      ...options,
      headers: { "content-type": "application/json", ...options.headers },
    });
    const body = await response.json();
    if (!response.ok) throw new Error(body.error || `HTTP ${response.status}`);
    return body;
  };
  return {
    createWallet: () => request("/wallet/new", { method: "POST" }),
    getBalance: (address) => request(`/balance/${encodeURIComponent(address)}`),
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
