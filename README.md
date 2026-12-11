# TaxStreem for Python

The TaxStreem API from Python: file returns with the NRS and LIRS, work out tax, read invoices, clear e-invoices, keep inventory and books for your merchants, and act for businesses that connected your app. Every endpoint in the [API reference](https://developer-portal.taxstreem.com/apis-reference) has a method here.

Python 3.10 or later.

```bash
pip install taxstreem-python
```

## Start

```python
import os
from taxstreem import TaxStreem

taxstreem = TaxStreem(os.environ["TAXSTREEM_API_KEY"], os.environ["TAXSTREEM_SHARED_SECRET"])

company = taxstreem.flux.validate_rc("RC38931")
print(company["data"])
```

Your key and shared secret are in the [developer portal](https://developer-portal.taxstreem.com). A `txsm_test_` key works with test data and costs nothing; a `txsm_live_` key does real work. Both use `https://api.taxstreem.com`, so going live is changing the key.

## How methods are called

Each product is an attribute (`taxstreem.flux`, `taxstreem.numen`, `taxstreem.countev`...) and each endpoint is a method named after its operation in the API reference, in snake_case. Arguments come in this order:

1. the values in the endpoint's path, in order (`merchant_id`, `item_id`...)
2. the request body as a dict, or for a GET the query as a dict
3. keyword options: `idempotency_key=`, `extra_query=`

```python
# POST with a body
cit = taxstreem.numen.cit_compute({
    "company": {"name": "Acme Foods Limited", "taxId": "2522507763846"},
    "taxYear": 2026,
    "transactionCount": 3840,
    "figures": {"revenueNgn": 420000000, "profitBeforeTaxNgn": 68500000},
})
print(cit["data"]["summary"]["payableNgn"])

# GET with a path value and a query
stock = taxstreem.countev.stock_levels("mer_123", {"low": True, "limit": 50})

# A path value, a body and your own idempotency key
taxstreem.countev.create_sale("mer_123", {"tillId": "till_1", "lines": []}, idempotency_key="sale-000123")
```

Every method returns the API's answer as sent: a dict with `status` and `data`. Field names in bodies are the API's own (camelCase), as the API reference shows them.

## Filing: sealing a login

Filing requests carry the business's tax portal login, sealed with your shared secret so only TaxStreem can open it:

```python
sealed = taxstreem.seal_login({"email": "finance@acme.example", "password": os.environ["NRS_PASSWORD"]})   # NRS
lirs = taxstreem.seal_login({"payerId": "C-0001234", "password": os.environ["LIRS_PASSWORD"]})             # LIRS

taxstreem.flux.vat_single({
    "filingId": "vat-2026-11-acme",
    "encryptedPayload": sealed,
    "taxId": "12345678-0001",
    "month": 11,
    "year": 2026,
    "vatAmount": 67500,
    "interestAmount": 0,
    "penaltyAmount": 0,
    "scheduleUrl": "https://files.example.com/vat-2026-11.xlsx",
})
```

The result arrives at your webhook.

## Webhooks

```python
from taxstreem import verify_webhook

@app.post("/webhooks/taxstreem")
def taxstreem_webhook():
    raw = request.get_data()  # the body exactly as received
    if not verify_webhook(raw, request.headers.get("X-Webhook-Signature"), os.environ["TAXSTREEM_WEBHOOK_SECRET"]):
        return "", 401
    event = request.get_json()
    return "", 200
```

## Errors and retries

A failed call raises `TaxStreemError` with `status`, `str(error)` for the message, `code` (for example `DAILY_CAP_EXCEEDED`) and `errors` (one entry per field the API refused).

```python
from taxstreem import TaxStreemError

try:
    taxstreem.numen.cit_compute(figures)
except TaxStreemError as e:
    print(e.status, e, e.errors)
```

Calls that cannot do the work twice (reads, and calls with an idempotency key or a filing id) are retried on network failures, 429, 500, 502, 503 and 504, up to twice by default with a growing, random wait. Where an endpoint takes an `Idempotency-Key`, the SDK sends yours or makes one for the call and keeps it across its retries. A spent daily cap is not retried. Other calls are made once.

Options: `TaxStreem(key, secret, max_retries=2, timeout_s=60, base_url=..., debug=False)`. `debug` logs each call's method, path and status, never the key or the body.

## Methods

<!-- methods:start -->

### `taxstreem.flux`

Flux: VAT, WHT and CIT returns with the NRS; PIT, PAYE, WHT and annual returns with LIRS.

| Method | Endpoint | What it does |
| --- | --- | --- |
| `cit_single(body)` | `POST /v1/flux/cit-filing/single` | File a CIT return |
| `company_annual_returns(body)` | `POST /v1/flux/company-filing/annual-returns` | File a company's annual returns |
| `company_operation(body)` | `POST /v1/flux/company-filing/operations` | After a company filing |
| `company_paye(body)` | `POST /v1/flux/company-filing/paye` | File a company's PAYE |
| `company_wht(body)` | `POST /v1/flux/company-filing/wht` | Raise a company's WHT bills |
| `pit_batch(body)` | `POST /v1/flux/pit-filing/batch` | File many PIT returns |
| `pit_operation(body)` | `POST /v1/flux/pit-filing/operations` | After a PIT filing |
| `pit_single(body)` | `POST /v1/flux/pit-filing/single` | File a PIT return |
| `tax_profile_read(body)` | `POST /v1/flux/tax-profile` | Read a tax profile |
| `tax_profile_get(filer_ref, query)` | `GET /v1/flux/tax-profile/{filerRef}` | Get a tax profile |
| `validate_rc(rc)` | `GET /v1/flux/validate/rc/{rc}` | Look up a company by RC number |
| `validate_tax_id(tax_id)` | `GET /v1/flux/validate/taxid/{taxId}` | Look up a business by Tax ID |
| `vat_batch(body)` | `POST /v1/flux/vat-filing/batch` | File many VAT returns |
| `vat_single(body)` | `POST /v1/flux/vat-filing/single` | File a VAT return |
| `wht_batch(body)` | `POST /v1/flux/wht-filing/batch` | File many WHT returns |
| `wht_single(body)` | `POST /v1/flux/wht-filing/single` | File a WHT return |

### `taxstreem.numen`

Numen: the tax treatment of transactions, CIT computations and PIT filing packs.

| Method | Endpoint | What it does |
| --- | --- | --- |
| `cit_compute(body)` | `POST /v1/numen/cit/compute` | Work out a company's CIT |
| `cit_compute_batch(body)` | `POST /v1/numen/cit/compute/batch` | Work out CIT for several companies |
| `cit_get(computation_id)` | `GET /v1/numen/cit/compute/{computationId}` | Get a CIT computation |
| `pit_pack(body)` | `POST /v1/numen/pit/filing-pack` | Work out a person's PIT |
| `get_pit_pack(pack_id, query)` | `GET /v1/numen/pit/filing-pack/{packId}` | Get a PIT filing pack |
| `pit_categories(pack_id, body)` | `PATCH /v1/numen/pit/filing-pack/{packId}/categories` | Confirm categories in a PIT pack |
| `treat_batch(body)` | `POST /v1/numen/transaction-tax-treatment/batch` | Tax treatment of many transactions |
| `batch_status(job_id)` | `GET /v1/numen/transaction-tax-treatment/batch/{job_id}/status` | Whether a job is still running |
| `treat_single(body)` | `POST /v1/numen/transaction-tax-treatment/single` | Tax treatment of a transaction |

### `taxstreem.prism`

Prism: supplier invoices read and checked, with the VAT and WHT on each line.

| Method | Endpoint | What it does |
| --- | --- | --- |
| `analyze_batch(body)` | `POST /v1/prism/invoice-analyze/batch` | Analyse many invoices |
| `batch_status(job_id)` | `GET /v1/prism/invoice-analyze/batch/{job_id}/status` | Whether a job is still running |
| `analyze_single(body)` | `POST /v1/prism/invoice-analyze/single` | Analyse an invoice |
| `treatment_batch(body)` | `POST /v1/prism/invoice-treatment/batch` | Analyse many invoices (older name) (older name) |
| `treatment_single(body)` | `POST /v1/prism/invoice-treatment/single` | Analyse an invoice (older name) (older name) |
| `treatment_status(job_id)` | `GET /v1/prism/invoice-treatment/{job_id}/status` | Whether a job is still running (older name) (older name) |

### `taxstreem.einvoicing`

E-invoicing: invoices validated, signed and cleared with the NRS.

| Method | Endpoint | What it does |
| --- | --- | --- |
| `entities(query)` | `GET /v1/einvoicing/entities` | Search NRS entities |
| `entity(id, query)` | `GET /v1/einvoicing/entities/{id}` | An NRS entity |
| `search_invoices(query)` | `GET /v1/einvoicing/invoices` | Search a merchant's invoices |
| `sign_invoice(body)` | `POST /v1/einvoicing/invoices/sign` | Sign an invoice |
| `validate_invoice(body)` | `POST /v1/einvoicing/invoices/validate` | Validate an invoice with NRS |
| `confirm_invoice(irn, query)` | `GET /v1/einvoicing/invoices/{irn}/confirm` | Confirm an invoice at NRS |
| `download_invoice(irn, query)` | `GET /v1/einvoicing/invoices/{irn}/download` | Download a signed invoice |
| `update_payment(irn, body)` | `PATCH /v1/einvoicing/invoices/{irn}/payment` | Update an invoice's payment status |
| `payment_qr(irn, body)` | `POST /v1/einvoicing/invoices/{irn}/payment-qr` | A QR code to pay an invoice |
| `qr(irn, body)` | `POST /v1/einvoicing/invoices/{irn}/qr` | NRS's QR code for an invoice |
| `confirm_transmission(irn, body)` | `PATCH /v1/einvoicing/invoices/{irn}/transmit` | Confirm receipt of a sent invoice |
| `transmit(irn, body)` | `POST /v1/einvoicing/invoices/{irn}/transmit` | Send a signed invoice to the buyer |
| `make_irn(body)` | `POST /v1/einvoicing/irn` | Make an IRN |
| `validate_irn(body)` | `POST /v1/einvoicing/irn/validate` | Check an IRN with NRS |
| `list_merchants()` | `GET /v1/einvoicing/merchants` | List your merchants |
| `create_merchant(body)` | `POST /v1/einvoicing/merchants` | Register a merchant |
| `remove_merchant(id)` | `DELETE /v1/einvoicing/merchants/{id}` | Remove a merchant |
| `get_merchant(id)` | `GET /v1/einvoicing/merchants/{id}` | Get a merchant |
| `update_merchant(id, body)` | `PATCH /v1/einvoicing/merchants/{id}` | Change a merchant |
| `vat_post_payment(body)` | `POST /v1/einvoicing/reports/vat-postpayment` | Report VAT after payment |
| `resources(list)` | `GET /v1/einvoicing/resources/{list}` | An NRS code list |
| `lookup_tin(tin, query)` | `GET /v1/einvoicing/transmit/lookup/tin/{tin}` | Look up sent invoices by TIN |
| `lookup_irn(irn, query)` | `GET /v1/einvoicing/transmit/lookup/{irn}` | Look up a sent invoice by IRN |

### `taxstreem.pit`

Hosted PIT: sessions on the page where a person files their personal income tax.

| Method | Endpoint | What it does |
| --- | --- | --- |
| `list_sessions(query)` | `GET /v1/pit/sessions` | List your PIT sessions |
| `create_session(body)` | `POST /v1/pit/sessions` | Open a hosted PIT session |
| `get_session(id)` | `GET /v1/pit/sessions/{id}` | Get a PIT session |
| `cancel_session(id)` | `POST /v1/pit/sessions/{id}/cancel` | Cancel a PIT session |
| `session_link(id, body)` | `POST /v1/pit/sessions/{id}/link` | Send a fresh link |

### `taxstreem.countev`

Countev: items, stock and sales for each merchant.

| Method | Endpoint | What it does |
| --- | --- | --- |
| `list_merchants(query)` | `GET /v1/countev/merchants` | List your merchants |
| `create_merchant(body)` | `POST /v1/countev/merchants` | Create a merchant |
| `get_merchant(id)` | `GET /v1/countev/merchants/{id}` | Get a merchant |
| `update_merchant(id, body)` | `PATCH /v1/countev/merchants/{id}` | Update a merchant |
| `list_items(id, query)` | `GET /v1/countev/merchants/{id}/items` | List items |
| `create_item(id, body)` | `POST /v1/countev/merchants/{id}/items` | Create an item |
| `get_item(id, item_id)` | `GET /v1/countev/merchants/{id}/items/{itemId}` | Get an item |
| `update_item(id, item_id, body)` | `PATCH /v1/countev/merchants/{id}/items/{itemId}` | Update an item |
| `opening_stock(id, item_id, body)` | `POST /v1/countev/merchants/{id}/items/{itemId}/opening-stock` | Record stock on hand |
| `list_locations(id)` | `GET /v1/countev/merchants/{id}/locations` | List locations |
| `create_location(id, body)` | `POST /v1/countev/merchants/{id}/locations` | Add a location |
| `update_location(id, location_id, body)` | `PATCH /v1/countev/merchants/{id}/locations/{locationId}` | Update a location |
| `report(id, report, query)` | `GET /v1/countev/merchants/{id}/reports/{report}` | An inventory report |
| `list_sales(id, query)` | `GET /v1/countev/merchants/{id}/sales` | List sales and returns |
| `create_sale(id, body)` | `POST /v1/countev/merchants/{id}/sales` | Record a sale |
| `get_sale(id, sale_id)` | `GET /v1/countev/merchants/{id}/sales/{saleId}` | Get a sale |
| `return_sale(id, sale_id, body)` | `POST /v1/countev/merchants/{id}/sales/{saleId}/returns` | Take a return |
| `void_sale(id, sale_id, body)` | `POST /v1/countev/merchants/{id}/sales/{saleId}/void` | Void a sale |
| `stock_levels(id, query)` | `GET /v1/countev/merchants/{id}/stock` | Stock on hand |
| `adjust_stock(id, body)` | `POST /v1/countev/merchants/{id}/stock/adjustments` | Adjust stock to a count |
| `stock_movements(id, query)` | `GET /v1/countev/merchants/{id}/stock/movements` | Stock movements |
| `receive_stock(id, body)` | `POST /v1/countev/merchants/{id}/stock/receipts` | Receive stock |
| `transfer_stock(id, body)` | `POST /v1/countev/merchants/{id}/stock/transfers` | Move stock between locations |
| `get_transfer(id, transfer_id)` | `GET /v1/countev/merchants/{id}/stock/transfers/{transferId}` | Get a transfer |
| `receive_transfer(id, transfer_id)` | `POST /v1/countev/merchants/{id}/stock/transfers/{transferId}/receive` | Receive a transfer |
| `list_tills(id)` | `GET /v1/countev/merchants/{id}/tills` | List tills |
| `create_till(id, body)` | `POST /v1/countev/merchants/{id}/tills` | Add a till |
| `remove_till(id, till_id)` | `DELETE /v1/countev/merchants/{id}/tills/{tillId}` | Remove a till |
| `update_till(id, till_id, body)` | `PATCH /v1/countev/merchants/{id}/tills/{tillId}` | Rename or move a till |

### `taxstreem.atlas`

Atlas: double-entry books, reports and financial statements for each merchant.

| Method | Endpoint | What it does |
| --- | --- | --- |
| `list_merchants(query)` | `GET /v1/atlas/merchants` | List your merchants |
| `create_merchant(body)` | `POST /v1/atlas/merchants` | Create a merchant |
| `get_merchant(id)` | `GET /v1/atlas/merchants/{id}` | Get a merchant |
| `update_merchant(id, body)` | `PATCH /v1/atlas/merchants/{id}` | Update a merchant |
| `accounts(id)` | `GET /v1/atlas/merchants/{id}/accounts` | Chart of accounts |
| `create_account(id, body)` | `POST /v1/atlas/merchants/{id}/accounts` | Add an account |
| `financial_statements(id, body)` | `POST /v1/atlas/merchants/{id}/reports/financial-statements` | Financial statements |
| `management_report(id, body)` | `POST /v1/atlas/merchants/{id}/reports/management` | Management accounts |
| `report(id, report, query)` | `GET /v1/atlas/merchants/{id}/reports/{report}` | A ledger report |
| `post_transaction(id, body)` | `POST /v1/atlas/merchants/{id}/transactions` | Post a transaction |
| `get_transaction(id, ref)` | `GET /v1/atlas/merchants/{id}/transactions/{ref}` | Get a transaction |
| `reverse_transaction(id, ref, body)` | `POST /v1/atlas/merchants/{id}/transactions/{ref}/reverse` | Reverse a transaction |

### `taxstreem.connect`

Connect with TaxStreem: act for businesses that connected your app.

| Method | Endpoint | What it does |
| --- | --- | --- |
| `list_connections(query)` | `GET /v1/connect/connections` | List your connections |
| `disconnect(id)` | `DELETE /v1/connect/connections/{id}` | Disconnect |
| `get_connection(id)` | `GET /v1/connect/connections/{id}` | Get a connection |
| `list_bills(id, query)` | `GET /v1/connect/connections/{id}/bills` | List bills |
| `create_bill(id, body)` | `POST /v1/connect/connections/{id}/bills` | Enter a bill |
| `get_bill(id, bill_id)` | `GET /v1/connect/connections/{id}/bills/{billId}` | Get a bill |
| `pay_bill(id, bill_id, body)` | `POST /v1/connect/connections/{id}/bills/{billId}/payments` | Pay a bill |
| `business(id)` | `GET /v1/connect/connections/{id}/business` | The business |
| `financial_statements(id, body)` | `POST /v1/connect/connections/{id}/financial-statements` | Financial statements |
| `list_invoices(id, query)` | `GET /v1/connect/connections/{id}/invoices` | List invoices |
| `create_invoice(id, body)` | `POST /v1/connect/connections/{id}/invoices` | Raise an invoice |
| `get_invoice(id, invoice_id)` | `GET /v1/connect/connections/{id}/invoices/{invoiceId}` | Get an invoice |
| `create_payout(id, body)` | `POST /v1/connect/connections/{id}/payouts` | Send a payout |
| `get_payout(id, payout_id)` | `GET /v1/connect/connections/{id}/payouts/{payoutId}` | Get a payout |
| `report(id, report, query)` | `GET /v1/connect/connections/{id}/reports/{report}` | A ledger report |
| `request_return(id, body)` | `POST /v1/connect/connections/{id}/returns` | Ask to file a VAT or WHT return |
| `get_return(id, return_id)` | `GET /v1/connect/connections/{id}/returns/{returnId}` | Where a return stands |
| `token(body)` | `POST /v1/connect/token` | Exchange the code for a connection |

<!-- methods:end -->

## Version 0.1 code

The version 0.1 names still work: `flux.file_vat_single`, `file_vat_batch`, `file_wht_single` and `file_wht_batch` with their dataclass payloads, and `encryption.encrypt_tax_pro_max_credential`. New code should use `flux.vat_single` (and friends) with dicts, and `seal_login`.

## Keeping up with the API

`taxstreem/_generated.py` and the method list above are written by `python3 scripts/generate.py` from the API's OpenAPI description at `https://api.taxstreem.com/v1/openapi.json`. Run it, then the tests, when the API changes.
