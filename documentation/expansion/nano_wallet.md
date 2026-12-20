# Nano XNO Wallet

**Topics** [Cryptocurrency and finance](../mkdocs/topics.md#cryptocurrency-and-finance)

Retrieve aggregate Nano address statistics from a public Nano RPC node.

Run the `nano_wallet` expansion on a `text` attribute containing a Nano (XNO) address. Queries the public Nano.to RPC endpoint with account_info and account_history. Legacy `xrb_` addresses are normalized to `nano_` for the lookup. The address checksum is verified locally before any request. No API key is needed. Only submit values you are authorized to share with this provider.

Returns a coin-address object with the address, XNO symbol, balance in XNO, block count and activity dates. The result links to the source attribute.

[Provider documentation](https://docs.nano.org/commands/rpc-protocol/) · [Nano](https://nano.org)

The local timestamp of the account's open block sets first_seen when the node recorded one. The account modification time sets last_seen. A partial provider window stays partial. If neither bound is available, the wallet inherits the source attribute’s observation window.
