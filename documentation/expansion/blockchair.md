# Blockchair Bitcoin Wallet

**Topics** [Cryptocurrency and finance](../mkdocs/topics.md#cryptocurrency-and-finance)

Retrieve aggregate Bitcoin address statistics from Blockchair.

Run the `blockchair` expansion on `btc` attributes. Requests only the address summary with both transaction and UTXO lists disabled. Set apikey for commercial use and higher limits. Check provider terms before using keyless access. The optional key is a query parameter and may be logged.

Returns a btc-wallet with received, spent and balance amounts in BTC and available activity dates. The result links to the source attribute. Only submit values you are authorized to share with this provider.

[Provider documentation](https://github.com/Blockchair/Blockchair.Support/blob/master/API_DOCUMENTATION_EN.md#link_300)

The earliest receiving or spending date sets first_seen. The latest sets last_seen. A partial provider window stays partial. If neither bound is available, the wallet inherits the source attribute’s observation window.
