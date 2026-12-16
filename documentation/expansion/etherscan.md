# Etherscan ETH Balance

**Topics** [Cryptocurrency and finance](../mkdocs/topics.md#cryptocurrency-and-finance)

Read the current ETH balance of a supplied Ethereum mainnet address.

Run the `etherscan` expansion on `text` attributes. Configure `apikey` before use. Use the address-crypto relation of a coin-address object. Verify the network before use because other chains share the address format. The snapshot contains no transaction history. The API key is in the query string and may appear in HTTP debug logs.

Returns a coin-address object with the supplied address, ETH symbol and balance in ether. The result links to the source attribute. Only submit values you are authorized to share with this provider.

[Provider documentation](https://docs.etherscan.io/api-reference/endpoint/balance)

The result inherits available `first_seen` and `last_seen` values from the source attribute as event context. Missing dates stay unset.
