"""Written by scripts/generate.py from the TaxStreem API's OpenAPI description (version 1.ec6659a4, 118 endpoints). Do not edit by hand."""
from __future__ import annotations

from typing import TYPE_CHECKING, Any, Mapping, Optional, Union
from urllib.parse import quote

if TYPE_CHECKING:
    from taxstreem.runtime import TaxStreemRuntime


def _q(value: Union[str, int]) -> str:
    return quote(str(value), safe="")


class FluxApi:
    """Flux: VAT, WHT and CIT returns with the NRS; PIT, PAYE, WHT and annual returns with LIRS."""

    def __init__(self, runtime: "TaxStreemRuntime") -> None:
        self._runtime = runtime

    def cit_single(self, body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        File a CIT return. ``POST /v1/flux/cit-filing/single``

        Files a company's annual CIT return with the NRS from a computation you made with POST /v1/numen/cit/compute.
        Flux is connected to the NRS portal: it fills the NRS CIT workbook from your schedule, files it and reports
        back. Included in the annual CIT price. The result comes to your webhook as developer.filing.completion or
        developer.filing.failed with taxType CIT. Sending the same filingId again returns the first answer.

        Priced as: flux.cit.filing.
        """
        return self._runtime.call("POST", f"/v1/flux/cit-filing/single", query=extra_query, body=body, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def company_annual_returns(self, body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        File a company's annual returns. ``POST /v1/flux/company-filing/annual-returns``

        Uploads the annual, projection, WHT and schedule returns for a year (due 31 January for the year before). The
        year is filed only with confirm: true, which makes the declaration and cannot be taken back; send the returns
        first, then confirm on its own filingId if you want a look in between. The state keeps the returns it refuses
        with its own error report, which comes back as a link. Charged flux.state.annual_returns when the declaration
        files the year. Seal the company's state portal login ({ payerId: "C-…", password }) with your shared secret
        (AES-256-GCM). It is used for this call, held seal…

        Priced as: flux.state.annual_returns.
        """
        return self._runtime.call("POST", f"/v1/flux/company-filing/annual-returns", query=extra_query, body=body, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def company_operation(self, body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        After a company filing. ``POST /v1/flux/company-filing/operations``

        check: test a company's portal login (needs encryptedPayload). pay_account: the account to pay a bill into,
        from TechPay or else Remita; TaxStreem never pays. status: whether the bill is paid. receipt: the official
        LIRS receipt for a bill paid through the account pay_account gave. pay_account, status and receipt need the
        filingId and the billReference. The answer comes to your webhook. Free.
        """
        return self._runtime.call("POST", f"/v1/flux/company-filing/operations", query=extra_query, body=body, idempotency="none", idempotency_key=idempotency_key, retry_safe=False)

    def company_paye(self, body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        File a company's PAYE. ``POST /v1/flux/company-filing/paye``

        Uploads the company's payroll for the month (the state needs it with every PAYE filing), waits for the state
        to process it, raises the PAYE bill and puts back any director the upload turned into an employer. States:
        lagos. Progress and the result come to your webhook as developer.state.filing.update, with LIRS's schedule for
        the bill and the bill itself as links. After it succeeds the company's tax profile is read again, free
        (developer.tax_profile.updated). Charged flux.state.paye when the bill is raised. Seal the company's state
        portal login ({ payerId: "C-…", password }) with your shared s…

        Priced as: flux.state.paye.
        """
        return self._runtime.call("POST", f"/v1/flux/company-filing/paye", query=extra_query, body=body, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def company_wht(self, body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Raise a company's WHT bills. ``POST /v1/flux/company-filing/wht``

        One bill per WHT head and period, with its beneficiaries (rows or an https CSV in the state's template) or,
        for the four heads that take one, an amount. Send rate (from Numen) and every row's tax must match its gross
        at that rate. Charged flux.state.wht for each bill raised. Results and documents come as
        developer.state.filing.update. Seal the company's state portal login ({ payerId: "C-…", password }) with your
        shared secret (AES-256-GCM). It is used for this call, held sealed until the filing finishes for the profile
        read that follows it, and never stored otherwise.

        Priced as: flux.state.wht.
        """
        return self._runtime.call("POST", f"/v1/flux/company-filing/wht", query=extra_query, body=body, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def pit_batch(self, body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        File many PIT returns. ``POST /v1/flux/pit-filing/batch``

        Up to 100; each is checked before any is started and filed on its own.

        Priced as: flux.pit.filing.
        """
        return self._runtime.call("POST", f"/v1/flux/pit-filing/batch", query=extra_query, body=body, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def pit_operation(self, body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        After a PIT filing. ``POST /v1/flux/pit-filing/operations``

        check: test a portal login. bill: raise the bill for a filed return. pay_account: the account to pay the bill
        into. status: whether the bill is paid. tcc_check and tcc_apply: the tax clearance certificate. Every
        operation except check needs the filingId of a filed return. pay_account needs the taxpayer's email and
        Nigerian mobile number, which the payment gateway asks for: the taxpayer given at filing, or contact { email,
        phone } here. The answer comes to your webhook. Seal the login with your shared secret (AES-256-GCM, as the
        integration guide shows). It is used for this call and never stor…
        """
        return self._runtime.call("POST", f"/v1/flux/pit-filing/operations", query=extra_query, body=body, idempotency="none", idempotency_key=idempotency_key, retry_safe=False)

    def pit_single(self, body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        File a PIT return. ``POST /v1/flux/pit-filing/single``

        Files one person's PIT return on their state tax portal from a ready PIT filing pack (Numen). States: lagos.
        Included in numen.pit.filing_pack. Progress comes to your webhook as developer.pit.filing.update. Seal the
        login with your shared secret (AES-256-GCM, as the integration guide shows). It is used for this call and
        never stored. The filingId is your idempotency key.

        Priced as: flux.pit.filing.
        """
        return self._runtime.call("POST", f"/v1/flux/pit-filing/single", query=extra_query, body=body, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def tax_profile_read(self, body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Read a tax profile. ``POST /v1/flux/tax-profile``

        Reads a company's or a person's tax profile from the state portal, changing nothing there: registration and
        tax station, directors and payroll (company), returns filed by year, bills and what is unpaid, periods due
        with their due dates, what still stops a tax clearance certificate, and copies of the certificates issued. The
        result comes to your webhook as developer.tax_profile.updated and stays readable with GET. A section the state
        would not show is named in failedSections and keeps its last value. Charged flux.state.profile when it is
        read; the read after each company filing is free. Seal t…

        Priced as: flux.state.profile.
        """
        return self._runtime.call("POST", f"/v1/flux/tax-profile", query=extra_query, body=body, idempotency="none", idempotency_key=idempotency_key, retry_safe=False)

    def tax_profile_get(self, filer_ref: Union[str, int], query: Optional[Mapping[str, Any]] = None, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Get a tax profile. ``GET /v1/flux/tax-profile/{filerRef}``

        The taxpayer's tax profile as last read, with its TCC copies as links valid for 24 hours. Free.
        """
        return self._runtime.call("GET", f"/v1/flux/tax-profile/{_q(filer_ref)}", query={**(query or {}), **(extra_query or {})}, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def validate_rc(self, rc: Union[str, int], *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Look up a company by RC number. ``GET /v1/flux/validate/rc/{rc}``

        The business as the CAC register has it. Charged flux.validation for each completed lookup, found or not.
        X-Credits-Used and X-Credits-Remaining headers say what it cost. On the sandbox, RC 1234567 finds a test
        company and anything else finds nothing.

        Priced as: flux.validation.
        """
        return self._runtime.call("GET", f"/v1/flux/validate/rc/{_q(rc)}", query=extra_query, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def validate_tax_id(self, tax_id: Union[str, int], *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Look up a business by Tax ID. ``GET /v1/flux/validate/taxid/{taxId}``

        The business as the CAC register has it. Charged flux.validation for each completed lookup, found or not.
        X-Credits-Used and X-Credits-Remaining headers say what it cost. On the sandbox, Tax ID 1234567890123 finds a
        test company and anything else finds nothing.

        Priced as: flux.validation.
        """
        return self._runtime.call("GET", f"/v1/flux/validate/taxid/{_q(tax_id)}", query=extra_query, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def vat_batch(self, body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        File many VAT returns. ``POST /v1/flux/vat-filing/batch``

        The same as a single filing for each item; each is filed on its own.

        Priced as: flux.return, flux.line_item.
        """
        return self._runtime.call("POST", f"/v1/flux/vat-filing/batch", query=extra_query, body=body, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def vat_single(self, body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        File a VAT return. ``POST /v1/flux/vat-filing/single``

        Files the month's VAT return on the business's tax portal. Send the sales and purchases (the schedule is built
        from them) or a scheduleUrl to a workbook you made, not both. Charged flux.return for the return and
        flux.line_item for each schedule row. Seal the login with your shared secret (AES-256-GCM, as the integration
        guide shows). It is used for this call and never stored. The filingId is your idempotency key.

        Priced as: flux.return, flux.line_item.
        """
        return self._runtime.call("POST", f"/v1/flux/vat-filing/single", query=extra_query, body=body, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def wht_batch(self, body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        File many WHT returns. ``POST /v1/flux/wht-filing/batch``

        Priced as: flux.return, flux.line_item.
        """
        return self._runtime.call("POST", f"/v1/flux/wht-filing/batch", query=extra_query, body=body, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def wht_single(self, body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        File a WHT return. ``POST /v1/flux/wht-filing/single``

        Files the month's withholding tax return. Charged flux.return for the return and flux.line_item for each
        schedule row. Seal the login with your shared secret (AES-256-GCM, as the integration guide shows). It is used
        for this call and never stored.

        Priced as: flux.return, flux.line_item.
        """
        return self._runtime.call("POST", f"/v1/flux/wht-filing/single", query=extra_query, body=body, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)


class NumenApi:
    """Numen: the tax treatment of transactions, CIT computations and PIT filing packs."""

    def __init__(self, runtime: "TaxStreemRuntime") -> None:
        self._runtime = runtime

    def cit_compute(self, body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Work out a company's CIT. ``POST /v1/numen/cit/compute``

        One company's companies income tax for a year, from its accounts: disallowed and allowed items, capital
        allowances, losses, CIT, minimum tax, the development levy, credits and what is payable, with every line of
        the computation. Answered in the response. Charged cit.annual once per company and year, by the transactions
        it recorded in the year; working the same year out again, and filing it with Flux, are included. Test keys are
        never charged.

        Priced as: cit.annual.
        """
        return self._runtime.call("POST", f"/v1/numen/cit/compute", query=extra_query, body=body, idempotency="none", idempotency_key=idempotency_key, retry_safe=False)

    def cit_compute_batch(self, body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Work out CIT for several companies. ``POST /v1/numen/cit/compute/batch``

        Up to 20 companies in one call. Each one is worked out, charged and answered on its own, so one refused
        company never stops the rest.

        Priced as: cit.annual.
        """
        return self._runtime.call("POST", f"/v1/numen/cit/compute/batch", query=extra_query, body=body, idempotency="none", idempotency_key=idempotency_key, retry_safe=False)

    def cit_get(self, computation_id: Union[str, int], *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Get a CIT computation. ``GET /v1/numen/cit/compute/{computationId}``

        A computation made earlier with a key of the same environment, as it was answered. Free.
        """
        return self._runtime.call("GET", f"/v1/numen/cit/compute/{_q(computation_id)}", query=extra_query, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def pit_pack(self, body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Work out a person's PIT. ``POST /v1/numen/pit/filing-pack``

        From the person's details, statements and transactions, a PIT filing pack: income sorted into categories,
        reliefs applied, the tax due, a computation document and what the state portal needs. Charged
        numen.pit.filing_pack once per person and tax year; it includes filing with Flux. For a page that does all of
        this with the person, see PIT sessions.

        Priced as: numen.pit.filing_pack.

        Sends an Idempotency-Key: yours from ``idempotency_key``, or a new one made for this call.
        """
        return self._runtime.call("POST", f"/v1/numen/pit/filing-pack", query=extra_query, body=body, idempotency="required", idempotency_key=idempotency_key, retry_safe=True)

    def get_pit_pack(self, pack_id: Union[str, int], query: Optional[Mapping[str, Any]] = None, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Get a PIT filing pack. ``GET /v1/numen/pit/filing-pack/{packId}``

        The latest version, or the one you ask for, with fresh links to the documents.
        """
        return self._runtime.call("GET", f"/v1/numen/pit/filing-pack/{_q(pack_id)}", query={**(query or {}), **(extra_query or {})}, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def pit_categories(self, pack_id: Union[str, int], body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Confirm categories in a PIT pack. ``PATCH /v1/numen/pit/filing-pack/{packId}/categories``

        Confirm or change what some payments were. The pack is worked out again as a new version. Free.
        """
        return self._runtime.call("PATCH", f"/v1/numen/pit/filing-pack/{_q(pack_id)}/categories", query=extra_query, body=body, idempotency="none", idempotency_key=idempotency_key, retry_safe=False)

    def treat_batch(self, body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Tax treatment of many transactions. ``POST /v1/numen/transaction-tax-treatment/batch``

        Send transactions as one flat list (up to 500) or grouped by business. Charged numens.transaction for each.
        Results come to your webhook in parts, then a completed event.

        Priced as: numens.transaction.

        Sends an Idempotency-Key: yours from ``idempotency_key``, or a new one made for this call.
        """
        return self._runtime.call("POST", f"/v1/numen/transaction-tax-treatment/batch", query=extra_query, body=body, idempotency="required", idempotency_key=idempotency_key, retry_safe=True)

    def batch_status(self, job_id: Union[str, int], *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Whether a job is still running. ``GET /v1/numen/transaction-tax-treatment/batch/{job_id}/status``

        The results themselves come to your webhook.
        """
        return self._runtime.call("GET", f"/v1/numen/transaction-tax-treatment/batch/{_q(job_id)}/status", query=extra_query, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def treat_single(self, body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Tax treatment of a transaction. ``POST /v1/numen/transaction-tax-treatment/single``

        How one business transaction is treated for tax: its category, VAT and WHT, and whether it is deductible.
        Charged numens.transaction once it is treated. The result comes to your webhook.

        Priced as: numens.transaction.

        Sends an Idempotency-Key: yours from ``idempotency_key``, or a new one made for this call.
        """
        return self._runtime.call("POST", f"/v1/numen/transaction-tax-treatment/single", query=extra_query, body=body, idempotency="required", idempotency_key=idempotency_key, retry_safe=True)


class PrismApi:
    """Prism: supplier invoices read and checked, with the VAT and WHT on each line."""

    def __init__(self, runtime: "TaxStreemRuntime") -> None:
        self._runtime = runtime

    def analyze_batch(self, body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Analyse many invoices. ``POST /v1/prism/invoice-analyze/batch``

        Many invoices at once, as one list or grouped by business. Charged prism.invoice for each.

        Priced as: prism.invoice.

        Sends an Idempotency-Key: yours from ``idempotency_key``, or a new one made for this call.
        """
        return self._runtime.call("POST", f"/v1/prism/invoice-analyze/batch", query=extra_query, body=body, idempotency="required", idempotency_key=idempotency_key, retry_safe=True)

    def batch_status(self, job_id: Union[str, int], *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Whether a job is still running. ``GET /v1/prism/invoice-analyze/batch/{job_id}/status``

        The results themselves come to your webhook.
        """
        return self._runtime.call("GET", f"/v1/prism/invoice-analyze/batch/{_q(job_id)}/status", query=extra_query, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def analyze_single(self, body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Analyse an invoice. ``POST /v1/prism/invoice-analyze/single``

        Reads an invoice (from its link or its lines) and says how it is treated for tax: VAT, WHT, and what in it
        looks wrong. Charged prism.invoice for each invoice. The result comes to your webhook.

        Priced as: prism.invoice.

        Sends an Idempotency-Key: yours from ``idempotency_key``, or a new one made for this call.
        """
        return self._runtime.call("POST", f"/v1/prism/invoice-analyze/single", query=extra_query, body=body, idempotency="required", idempotency_key=idempotency_key, retry_safe=True)

    def treatment_batch(self, body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Analyse many invoices (older name). ``POST /v1/prism/invoice-treatment/batch``

        The same as the invoice-analyze endpoint, under its older name.

        Priced as: prism.invoice.

        Sends an Idempotency-Key: yours from ``idempotency_key``, or a new one made for this call.

        Deprecated: an older name; the API reference names its replacement.
        """
        return self._runtime.call("POST", f"/v1/prism/invoice-treatment/batch", query=extra_query, body=body, idempotency="required", idempotency_key=idempotency_key, retry_safe=True)

    def treatment_single(self, body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Analyse an invoice (older name). ``POST /v1/prism/invoice-treatment/single``

        The same as the invoice-analyze endpoint, under its older name.

        Priced as: prism.invoice.

        Sends an Idempotency-Key: yours from ``idempotency_key``, or a new one made for this call.

        Deprecated: an older name; the API reference names its replacement.
        """
        return self._runtime.call("POST", f"/v1/prism/invoice-treatment/single", query=extra_query, body=body, idempotency="required", idempotency_key=idempotency_key, retry_safe=True)

    def treatment_status(self, job_id: Union[str, int], *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Whether a job is still running (older name). ``GET /v1/prism/invoice-treatment/{job_id}/status``

        The same as the invoice-analyze endpoint, under its older name.

        Deprecated: an older name; the API reference names its replacement.
        """
        return self._runtime.call("GET", f"/v1/prism/invoice-treatment/{_q(job_id)}/status", query=extra_query, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)


class EinvoicingApi:
    """E-invoicing: invoices validated, signed and cleared with the NRS."""

    def __init__(self, runtime: "TaxStreemRuntime") -> None:
        self._runtime = runtime

    def entities(self, query: Mapping[str, Any], *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Search NRS entities. ``GET /v1/einvoicing/entities``
        """
        return self._runtime.call("GET", f"/v1/einvoicing/entities", query={**(query or {}), **(extra_query or {})}, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def entity(self, id: Union[str, int], query: Mapping[str, Any], *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        An NRS entity. ``GET /v1/einvoicing/entities/{id}``
        """
        return self._runtime.call("GET", f"/v1/einvoicing/entities/{_q(id)}", query={**(query or {}), **(extra_query or {})}, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def search_invoices(self, query: Mapping[str, Any], *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Search a merchant's invoices. ``GET /v1/einvoicing/invoices``
        """
        return self._runtime.call("GET", f"/v1/einvoicing/invoices", query={**(query or {}), **(extra_query or {})}, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def sign_invoice(self, body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Sign an invoice. ``POST /v1/einvoicing/invoices/sign``

        NRS signs (clears) the invoice. Charged einvoicing.invoice once per IRN, only when NRS signs it; sending the
        same IRN again is not charged again. With the merchant's crypto keys, the QR code comes back too. If NRS does
        not answer, ask /invoices/{irn}/confirm before sending it again.

        Priced as: einvoicing.invoice.
        """
        return self._runtime.call("POST", f"/v1/einvoicing/invoices/sign", query=extra_query, body=body, idempotency="none", idempotency_key=idempotency_key, retry_safe=False)

    def validate_invoice(self, body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Validate an invoice with NRS. ``POST /v1/einvoicing/invoices/validate``

        NRS checks the invoice without signing it. Free.
        """
        return self._runtime.call("POST", f"/v1/einvoicing/invoices/validate", query=extra_query, body=body, idempotency="none", idempotency_key=idempotency_key, retry_safe=False)

    def confirm_invoice(self, irn: Union[str, int], query: Mapping[str, Any], *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Confirm an invoice at NRS. ``GET /v1/einvoicing/invoices/{irn}/confirm``

        Whether NRS has the invoice signed.
        """
        return self._runtime.call("GET", f"/v1/einvoicing/invoices/{_q(irn)}/confirm", query={**(query or {}), **(extra_query or {})}, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def download_invoice(self, irn: Union[str, int], query: Mapping[str, Any], *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Download a signed invoice. ``GET /v1/einvoicing/invoices/{irn}/download``
        """
        return self._runtime.call("GET", f"/v1/einvoicing/invoices/{_q(irn)}/download", query={**(query or {}), **(extra_query or {})}, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def update_payment(self, irn: Union[str, int], body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Update an invoice's payment status. ``PATCH /v1/einvoicing/invoices/{irn}/payment``
        """
        return self._runtime.call("PATCH", f"/v1/einvoicing/invoices/{_q(irn)}/payment", query=extra_query, body=body, idempotency="none", idempotency_key=idempotency_key, retry_safe=False)

    def payment_qr(self, irn: Union[str, int], body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        A QR code to pay an invoice. ``POST /v1/einvoicing/invoices/{irn}/payment-qr``

        A dynamic EMVCo (NIBSS NQR) code for the amount, carrying the IRN, from the merchant's NQR registration.
        Nothing is sent to NRS. Free.
        """
        return self._runtime.call("POST", f"/v1/einvoicing/invoices/{_q(irn)}/payment-qr", query=extra_query, body=body, idempotency="none", idempotency_key=idempotency_key, retry_safe=False)

    def qr(self, irn: Union[str, int], body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        NRS's QR code for an invoice. ``POST /v1/einvoicing/invoices/{irn}/qr``

        Needs the merchant's crypto keys. Free.
        """
        return self._runtime.call("POST", f"/v1/einvoicing/invoices/{_q(irn)}/qr", query=extra_query, body=body, idempotency="none", idempotency_key=idempotency_key, retry_safe=False)

    def confirm_transmission(self, irn: Union[str, int], body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Confirm receipt of a sent invoice. ``PATCH /v1/einvoicing/invoices/{irn}/transmit``

        For the buyer's side.
        """
        return self._runtime.call("PATCH", f"/v1/einvoicing/invoices/{_q(irn)}/transmit", query=extra_query, body=body, idempotency="none", idempotency_key=idempotency_key, retry_safe=False)

    def transmit(self, irn: Union[str, int], body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Send a signed invoice to the buyer. ``POST /v1/einvoicing/invoices/{irn}/transmit``
        """
        return self._runtime.call("POST", f"/v1/einvoicing/invoices/{_q(irn)}/transmit", query=extra_query, body=body, idempotency="none", idempotency_key=idempotency_key, retry_safe=False)

    def make_irn(self, body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Make an IRN. ``POST /v1/einvoicing/irn``

        From the invoice number, the merchant's Service ID and the issue date, as NRS's template has it. Nothing is
        sent to NRS. Free.
        """
        return self._runtime.call("POST", f"/v1/einvoicing/irn", query=extra_query, body=body, idempotency="none", idempotency_key=idempotency_key, retry_safe=False)

    def validate_irn(self, body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Check an IRN with NRS. ``POST /v1/einvoicing/irn/validate``
        """
        return self._runtime.call("POST", f"/v1/einvoicing/irn/validate", query=extra_query, body=body, idempotency="none", idempotency_key=idempotency_key, retry_safe=False)

    def list_merchants(self, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        List your merchants. ``GET /v1/einvoicing/merchants``
        """
        return self._runtime.call("GET", f"/v1/einvoicing/merchants", query=extra_query, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def create_merchant(self, body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Register a merchant. ``POST /v1/einvoicing/merchants``

        A business whose invoices you sign, with its own NRS keys. The keys are checked with NRS straight away. Test
        keys register the merchant on NRS's sandbox. Free.
        """
        return self._runtime.call("POST", f"/v1/einvoicing/merchants", query=extra_query, body=body, idempotency="none", idempotency_key=idempotency_key, retry_safe=False)

    def remove_merchant(self, id: Union[str, int], *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Remove a merchant. ``DELETE /v1/einvoicing/merchants/{id}``

        Its keys are deleted. Invoices already signed stay with NRS.
        """
        return self._runtime.call("DELETE", f"/v1/einvoicing/merchants/{_q(id)}", query=extra_query, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=False)

    def get_merchant(self, id: Union[str, int], *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Get a merchant. ``GET /v1/einvoicing/merchants/{id}``
        """
        return self._runtime.call("GET", f"/v1/einvoicing/merchants/{_q(id)}", query=extra_query, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def update_merchant(self, id: Union[str, int], body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Change a merchant. ``PATCH /v1/einvoicing/merchants/{id}``

        Change the name or reference, or replace the NRS keys (checked with NRS again).
        """
        return self._runtime.call("PATCH", f"/v1/einvoicing/merchants/{_q(id)}", query=extra_query, body=body, idempotency="none", idempotency_key=idempotency_key, retry_safe=False)

    def vat_post_payment(self, body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Report VAT after payment. ``POST /v1/einvoicing/reports/vat-postpayment``
        """
        return self._runtime.call("POST", f"/v1/einvoicing/reports/vat-postpayment", query=extra_query, body=body, idempotency="none", idempotency_key=idempotency_key, retry_safe=False)

    def resources(self, list: Union[str, int], *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        An NRS code list. ``GET /v1/einvoicing/resources/{list}``

        The codes NRS accepts in an invoice. Free; kept for a while, so repeat calls are quick.
        """
        return self._runtime.call("GET", f"/v1/einvoicing/resources/{_q(list)}", query=extra_query, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def lookup_tin(self, tin: Union[str, int], query: Mapping[str, Any], *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Look up sent invoices by TIN. ``GET /v1/einvoicing/transmit/lookup/tin/{tin}``
        """
        return self._runtime.call("GET", f"/v1/einvoicing/transmit/lookup/tin/{_q(tin)}", query={**(query or {}), **(extra_query or {})}, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def lookup_irn(self, irn: Union[str, int], query: Mapping[str, Any], *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Look up a sent invoice by IRN. ``GET /v1/einvoicing/transmit/lookup/{irn}``
        """
        return self._runtime.call("GET", f"/v1/einvoicing/transmit/lookup/{_q(irn)}", query={**(query or {}), **(extra_query or {})}, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)


class PitApi:
    """Hosted PIT: sessions on the page where a person files their personal income tax."""

    def __init__(self, runtime: "TaxStreemRuntime") -> None:
        self._runtime = runtime

    def list_sessions(self, query: Optional[Mapping[str, Any]] = None, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        List your PIT sessions. ``GET /v1/pit/sessions``

        Newest first.
        """
        return self._runtime.call("GET", f"/v1/pit/sessions", query={**(query or {}), **(extra_query or {})}, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def create_session(self, body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Open a hosted PIT session. ``POST /v1/pit/sessions``

        Gives you a link to send the person. On that page, in your colours, they check their details, confirm their
        income, see their tax and file. The page works out the tax as a PIT filing pack (charged numen.pit.filing_pack
        when it is worked out) and files with the person's own tax portal login, which is never stored. Every change
        of status is sent to your webhook as pit.session.updated. The link is shown once; ask for a fresh one with
        POST /v1/pit/sessions/{id}/link.

        Priced as: numen.pit.filing_pack, flux.pit.filing.
        """
        return self._runtime.call("POST", f"/v1/pit/sessions", query=extra_query, body=body, idempotency="none", idempotency_key=idempotency_key, retry_safe=False)

    def get_session(self, id: Union[str, int], *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Get a PIT session. ``GET /v1/pit/sessions/{id}``
        """
        return self._runtime.call("GET", f"/v1/pit/sessions/{_q(id)}", query=extra_query, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def cancel_session(self, id: Union[str, int], *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Cancel a PIT session. ``POST /v1/pit/sessions/{id}/cancel``

        The link stops working. Not once filing has started.
        """
        return self._runtime.call("POST", f"/v1/pit/sessions/{_q(id)}/cancel", query=extra_query, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=False)

    def session_link(self, id: Union[str, int], body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Send a fresh link. ``POST /v1/pit/sessions/{id}/link``

        The old link stops working. Also brings an expired session back. Not for a filed or cancelled session.
        """
        return self._runtime.call("POST", f"/v1/pit/sessions/{_q(id)}/link", query=extra_query, body=body, idempotency="none", idempotency_key=idempotency_key, retry_safe=False)


class CountevApi:
    """Countev: items, stock and sales for each merchant."""

    def __init__(self, runtime: "TaxStreemRuntime") -> None:
        self._runtime = runtime

    def list_merchants(self, query: Optional[Mapping[str, Any]] = None, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        List your merchants. ``GET /v1/countev/merchants``

        Newest first.
        """
        return self._runtime.call("GET", f"/v1/countev/merchants", query={**(query or {}), **(extra_query or {})}, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def create_merchant(self, body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Create a merchant. ``POST /v1/countev/merchants``

        A merchant is one business you serve. A merchant made under Countev or Atlas is the same merchant under both.
        Free.

        Sends an Idempotency-Key: yours from ``idempotency_key``, or a new one made for this call.
        """
        return self._runtime.call("POST", f"/v1/countev/merchants", query=extra_query, body=body, idempotency="optional", idempotency_key=idempotency_key, retry_safe=True)

    def get_merchant(self, id: Union[str, int], *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Get a merchant. ``GET /v1/countev/merchants/{id}``
        """
        return self._runtime.call("GET", f"/v1/countev/merchants/{_q(id)}", query=extra_query, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def update_merchant(self, id: Union[str, int], body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Update a merchant. ``PATCH /v1/countev/merchants/{id}``

        Only what you send changes.

        Sends an Idempotency-Key: yours from ``idempotency_key``, or a new one made for this call.
        """
        return self._runtime.call("PATCH", f"/v1/countev/merchants/{_q(id)}", query=extra_query, body=body, idempotency="optional", idempotency_key=idempotency_key, retry_safe=True)

    def list_items(self, id: Union[str, int], query: Optional[Mapping[str, Any]] = None, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        List items. ``GET /v1/countev/merchants/{id}/items``

        Oldest first, a page at a time. Free.
        """
        return self._runtime.call("GET", f"/v1/countev/merchants/{_q(id)}/items", query={**(query or {}), **(extra_query or {})}, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def create_item(self, id: Union[str, int], body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Create an item. ``POST /v1/countev/merchants/{id}/items``

        Create a product, and record the stock already on hand with openingStock. The first stock or sale call of a
        calendar month for a merchant charges countev.merchant_month; it shows as `charged` in that answer.

        Priced as: countev.merchant_month.

        Sends an Idempotency-Key: yours from ``idempotency_key``, or a new one made for this call.
        """
        return self._runtime.call("POST", f"/v1/countev/merchants/{_q(id)}/items", query=extra_query, body=body, idempotency="optional", idempotency_key=idempotency_key, retry_safe=True)

    def get_item(self, id: Union[str, int], item_id: Union[str, int], *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Get an item. ``GET /v1/countev/merchants/{id}/items/{itemId}``
        """
        return self._runtime.call("GET", f"/v1/countev/merchants/{_q(id)}/items/{_q(item_id)}", query=extra_query, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def update_item(self, id: Union[str, int], item_id: Union[str, int], body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Update an item. ``PATCH /v1/countev/merchants/{id}/items/{itemId}``

        The first stock or sale call of a calendar month for a merchant charges countev.merchant_month; it shows as
        `charged` in that answer.

        Priced as: countev.merchant_month.

        Sends an Idempotency-Key: yours from ``idempotency_key``, or a new one made for this call.
        """
        return self._runtime.call("PATCH", f"/v1/countev/merchants/{_q(id)}/items/{_q(item_id)}", query=extra_query, body=body, idempotency="optional", idempotency_key=idempotency_key, retry_safe=True)

    def opening_stock(self, id: Union[str, int], item_id: Union[str, int], body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Record stock on hand. ``POST /v1/countev/merchants/{id}/items/{itemId}/opening-stock``

        For an item with no stock yet: what is on the shelf when you start. After that, use stock receipts and
        adjustments. The first stock or sale call of a calendar month for a merchant charges countev.merchant_month;
        it shows as `charged` in that answer.

        Priced as: countev.merchant_month.

        Sends an Idempotency-Key: yours from ``idempotency_key``, or a new one made for this call.
        """
        return self._runtime.call("POST", f"/v1/countev/merchants/{_q(id)}/items/{_q(item_id)}/opening-stock", query=extra_query, body=body, idempotency="optional", idempotency_key=idempotency_key, retry_safe=True)

    def list_locations(self, id: Union[str, int], *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        List locations. ``GET /v1/countev/merchants/{id}/locations``
        """
        return self._runtime.call("GET", f"/v1/countev/merchants/{_q(id)}/locations", query=extra_query, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def create_location(self, id: Union[str, int], body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Add a location. ``POST /v1/countev/merchants/{id}/locations``

        A merchant can have up to 2 locations. Free.

        Sends an Idempotency-Key: yours from ``idempotency_key``, or a new one made for this call.
        """
        return self._runtime.call("POST", f"/v1/countev/merchants/{_q(id)}/locations", query=extra_query, body=body, idempotency="optional", idempotency_key=idempotency_key, retry_safe=True)

    def update_location(self, id: Union[str, int], location_id: Union[str, int], body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Update a location. ``PATCH /v1/countev/merchants/{id}/locations/{locationId}``

        Sends an Idempotency-Key: yours from ``idempotency_key``, or a new one made for this call.
        """
        return self._runtime.call("PATCH", f"/v1/countev/merchants/{_q(id)}/locations/{_q(location_id)}", query=extra_query, body=body, idempotency="optional", idempotency_key=idempotency_key, retry_safe=True)

    def report(self, id: Union[str, int], report: Union[str, int], query: Optional[Mapping[str, Any]] = None, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        An inventory report. ``GET /v1/countev/merchants/{id}/reports/{report}``

        stock-card needs itemId. Free.
        """
        return self._runtime.call("GET", f"/v1/countev/merchants/{_q(id)}/reports/{_q(report)}", query={**(query or {}), **(extra_query or {})}, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def list_sales(self, id: Union[str, int], query: Optional[Mapping[str, Any]] = None, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        List sales and returns. ``GET /v1/countev/merchants/{id}/sales``

        Newest first. Free.
        """
        return self._runtime.call("GET", f"/v1/countev/merchants/{_q(id)}/sales", query={**(query or {}), **(extra_query or {})}, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def create_sale(self, id: Union[str, int], body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Record a sale. ``POST /v1/countev/merchants/{id}/sales``

        A sale at a till or location: takes the stock, records the payment and posts it to the merchant's books. The
        first stock or sale call of a calendar month for a merchant charges countev.merchant_month; it shows as
        `charged` in that answer.

        Priced as: countev.merchant_month.

        Sends an Idempotency-Key: yours from ``idempotency_key``, or a new one made for this call.
        """
        return self._runtime.call("POST", f"/v1/countev/merchants/{_q(id)}/sales", query=extra_query, body=body, idempotency="optional", idempotency_key=idempotency_key, retry_safe=True)

    def get_sale(self, id: Union[str, int], sale_id: Union[str, int], *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Get a sale. ``GET /v1/countev/merchants/{id}/sales/{saleId}``
        """
        return self._runtime.call("GET", f"/v1/countev/merchants/{_q(id)}/sales/{_q(sale_id)}", query=extra_query, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def return_sale(self, id: Union[str, int], sale_id: Union[str, int], body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Take a return. ``POST /v1/countev/merchants/{id}/sales/{saleId}/returns``

        Some or all of a sale comes back. The first stock or sale call of a calendar month for a merchant charges
        countev.merchant_month; it shows as `charged` in that answer.

        Priced as: countev.merchant_month.

        Sends an Idempotency-Key: yours from ``idempotency_key``, or a new one made for this call.
        """
        return self._runtime.call("POST", f"/v1/countev/merchants/{_q(id)}/sales/{_q(sale_id)}/returns", query=extra_query, body=body, idempotency="optional", idempotency_key=idempotency_key, retry_safe=True)

    def void_sale(self, id: Union[str, int], sale_id: Union[str, int], body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Void a sale. ``POST /v1/countev/merchants/{id}/sales/{saleId}/void``

        For a sale made in error: the stock comes back and the books are reversed. The first stock or sale call of a
        calendar month for a merchant charges countev.merchant_month; it shows as `charged` in that answer.

        Priced as: countev.merchant_month.

        Sends an Idempotency-Key: yours from ``idempotency_key``, or a new one made for this call.
        """
        return self._runtime.call("POST", f"/v1/countev/merchants/{_q(id)}/sales/{_q(sale_id)}/void", query=extra_query, body=body, idempotency="optional", idempotency_key=idempotency_key, retry_safe=True)

    def stock_levels(self, id: Union[str, int], query: Optional[Mapping[str, Any]] = None, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Stock on hand. ``GET /v1/countev/merchants/{id}/stock``

        By item and location. Free.
        """
        return self._runtime.call("GET", f"/v1/countev/merchants/{_q(id)}/stock", query={**(query or {}), **(extra_query or {})}, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def adjust_stock(self, id: Union[str, int], body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Adjust stock to a count. ``POST /v1/countev/merchants/{id}/stock/adjustments``

        Set what is on the shelf at a location, item by item, with a reason for each difference (breakage, expired,
        theft, miscount, unrecorded_sale, other). The first stock or sale call of a calendar month for a merchant
        charges countev.merchant_month; it shows as `charged` in that answer.

        Priced as: countev.merchant_month.

        Sends an Idempotency-Key: yours from ``idempotency_key``, or a new one made for this call.
        """
        return self._runtime.call("POST", f"/v1/countev/merchants/{_q(id)}/stock/adjustments", query=extra_query, body=body, idempotency="optional", idempotency_key=idempotency_key, retry_safe=True)

    def stock_movements(self, id: Union[str, int], query: Optional[Mapping[str, Any]] = None, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Stock movements. ``GET /v1/countev/merchants/{id}/stock/movements``

        Every change to stock, newest first. Free.
        """
        return self._runtime.call("GET", f"/v1/countev/merchants/{_q(id)}/stock/movements", query={**(query or {}), **(extra_query or {})}, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def receive_stock(self, id: Union[str, int], body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Receive stock. ``POST /v1/countev/merchants/{id}/stock/receipts``

        Stock bought from a supplier, received at a location. Updates the average cost and records what is owed to the
        supplier. The first stock or sale call of a calendar month for a merchant charges countev.merchant_month; it
        shows as `charged` in that answer.

        Priced as: countev.merchant_month.

        Sends an Idempotency-Key: yours from ``idempotency_key``, or a new one made for this call.
        """
        return self._runtime.call("POST", f"/v1/countev/merchants/{_q(id)}/stock/receipts", query=extra_query, body=body, idempotency="optional", idempotency_key=idempotency_key, retry_safe=True)

    def transfer_stock(self, id: Union[str, int], body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Move stock between locations. ``POST /v1/countev/merchants/{id}/stock/transfers``

        Stock leaves at once and is in transit until received (or receive it at once with receive: true). The first
        stock or sale call of a calendar month for a merchant charges countev.merchant_month; it shows as `charged` in
        that answer.

        Priced as: countev.merchant_month.

        Sends an Idempotency-Key: yours from ``idempotency_key``, or a new one made for this call.
        """
        return self._runtime.call("POST", f"/v1/countev/merchants/{_q(id)}/stock/transfers", query=extra_query, body=body, idempotency="optional", idempotency_key=idempotency_key, retry_safe=True)

    def get_transfer(self, id: Union[str, int], transfer_id: Union[str, int], *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Get a transfer. ``GET /v1/countev/merchants/{id}/stock/transfers/{transferId}``
        """
        return self._runtime.call("GET", f"/v1/countev/merchants/{_q(id)}/stock/transfers/{_q(transfer_id)}", query=extra_query, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def receive_transfer(self, id: Union[str, int], transfer_id: Union[str, int], *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Receive a transfer. ``POST /v1/countev/merchants/{id}/stock/transfers/{transferId}/receive``

        Receiving one already received changes nothing. The first stock or sale call of a calendar month for a
        merchant charges countev.merchant_month; it shows as `charged` in that answer.

        Priced as: countev.merchant_month.

        Sends an Idempotency-Key: yours from ``idempotency_key``, or a new one made for this call.
        """
        return self._runtime.call("POST", f"/v1/countev/merchants/{_q(id)}/stock/transfers/{_q(transfer_id)}/receive", query=extra_query, body=None, idempotency="optional", idempotency_key=idempotency_key, retry_safe=True)

    def list_tills(self, id: Union[str, int], *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        List tills. ``GET /v1/countev/merchants/{id}/tills``
        """
        return self._runtime.call("GET", f"/v1/countev/merchants/{_q(id)}/tills", query=extra_query, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def create_till(self, id: Union[str, int], body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Add a till. ``POST /v1/countev/merchants/{id}/tills``

        A till is a checkout point at a location. Up to 2 per merchant; names are unique in the merchant. Free.
        """
        return self._runtime.call("POST", f"/v1/countev/merchants/{_q(id)}/tills", query=extra_query, body=body, idempotency="none", idempotency_key=idempotency_key, retry_safe=False)

    def remove_till(self, id: Union[str, int], till_id: Union[str, int], *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Remove a till. ``DELETE /v1/countev/merchants/{id}/tills/{tillId}``

        Sales made at it keep its id.
        """
        return self._runtime.call("DELETE", f"/v1/countev/merchants/{_q(id)}/tills/{_q(till_id)}", query=extra_query, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=False)

    def update_till(self, id: Union[str, int], till_id: Union[str, int], body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Rename or move a till. ``PATCH /v1/countev/merchants/{id}/tills/{tillId}``
        """
        return self._runtime.call("PATCH", f"/v1/countev/merchants/{_q(id)}/tills/{_q(till_id)}", query=extra_query, body=body, idempotency="none", idempotency_key=idempotency_key, retry_safe=False)


class AtlasApi:
    """Atlas: double-entry books, reports and financial statements for each merchant."""

    def __init__(self, runtime: "TaxStreemRuntime") -> None:
        self._runtime = runtime

    def list_merchants(self, query: Optional[Mapping[str, Any]] = None, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        List your merchants. ``GET /v1/atlas/merchants``

        Newest first.
        """
        return self._runtime.call("GET", f"/v1/atlas/merchants", query={**(query or {}), **(extra_query or {})}, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def create_merchant(self, body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Create a merchant. ``POST /v1/atlas/merchants``

        A merchant is one business you serve. A merchant made under Countev or Atlas is the same merchant under both.
        Free.

        Sends an Idempotency-Key: yours from ``idempotency_key``, or a new one made for this call.
        """
        return self._runtime.call("POST", f"/v1/atlas/merchants", query=extra_query, body=body, idempotency="optional", idempotency_key=idempotency_key, retry_safe=True)

    def get_merchant(self, id: Union[str, int], *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Get a merchant. ``GET /v1/atlas/merchants/{id}``
        """
        return self._runtime.call("GET", f"/v1/atlas/merchants/{_q(id)}", query=extra_query, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def update_merchant(self, id: Union[str, int], body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Update a merchant. ``PATCH /v1/atlas/merchants/{id}``

        Only what you send changes.

        Sends an Idempotency-Key: yours from ``idempotency_key``, or a new one made for this call.
        """
        return self._runtime.call("PATCH", f"/v1/atlas/merchants/{_q(id)}", query=extra_query, body=body, idempotency="optional", idempotency_key=idempotency_key, retry_safe=True)

    def accounts(self, id: Union[str, int], *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Chart of accounts. ``GET /v1/atlas/merchants/{id}/accounts``

        Every account and heading, with its balance. Free.
        """
        return self._runtime.call("GET", f"/v1/atlas/merchants/{_q(id)}/accounts", query=extra_query, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def create_account(self, id: Union[str, int], body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Add an account. ``POST /v1/atlas/merchants/{id}/accounts``

        Under a heading below the top level (for example 6200). It takes the next free code in that heading's block.
        Free.

        Sends an Idempotency-Key: yours from ``idempotency_key``, or a new one made for this call.
        """
        return self._runtime.call("POST", f"/v1/atlas/merchants/{_q(id)}/accounts", query=extra_query, body=body, idempotency="optional", idempotency_key=idempotency_key, retry_safe=True)

    def financial_statements(self, id: Union[str, int], body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Financial statements. ``POST /v1/atlas/merchants/{id}/reports/financial-statements``

        The full set for the period: financial position, profit or loss, changes in equity, cash flows and notes, with
        the tax computation. Charged atlas.financial_statements when it is produced.

        Priced as: atlas.financial_statements.
        """
        return self._runtime.call("POST", f"/v1/atlas/merchants/{_q(id)}/reports/financial-statements", query=extra_query, body=body, idempotency="none", idempotency_key=idempotency_key, retry_safe=False)

    def management_report(self, id: Union[str, int], body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Management accounts. ``POST /v1/atlas/merchants/{id}/reports/management``

        Income and costs for the period, month by month. Charged atlas.management_report when it is produced.

        Priced as: atlas.management_report.
        """
        return self._runtime.call("POST", f"/v1/atlas/merchants/{_q(id)}/reports/management", query=extra_query, body=body, idempotency="none", idempotency_key=idempotency_key, retry_safe=False)

    def report(self, id: Union[str, int], report: Union[str, int], query: Optional[Mapping[str, Any]] = None, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        A ledger report. ``GET /v1/atlas/merchants/{id}/reports/{report}``

        Free. account narrows general-ledger and account-ledger to one account.
        """
        return self._runtime.call("GET", f"/v1/atlas/merchants/{_q(id)}/reports/{_q(report)}", query={**(query or {}), **(extra_query or {})}, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def post_transaction(self, id: Union[str, int], body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Post a transaction. ``POST /v1/atlas/merchants/{id}/transactions``

        A balanced double-entry journal in the merchant's ledger. Charged atlas.transaction once it is posted; a
        repeat with the same Idempotency-Key is not charged again.

        Priced as: atlas.transaction.

        Sends an Idempotency-Key: yours from ``idempotency_key``, or a new one made for this call.
        """
        return self._runtime.call("POST", f"/v1/atlas/merchants/{_q(id)}/transactions", query=extra_query, body=body, idempotency="optional", idempotency_key=idempotency_key, retry_safe=True)

    def get_transaction(self, id: Union[str, int], ref: Union[str, int], *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Get a transaction. ``GET /v1/atlas/merchants/{id}/transactions/{ref}``
        """
        return self._runtime.call("GET", f"/v1/atlas/merchants/{_q(id)}/transactions/{_q(ref)}", query=extra_query, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def reverse_transaction(self, id: Union[str, int], ref: Union[str, int], body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Reverse a transaction. ``POST /v1/atlas/merchants/{id}/transactions/{ref}/reverse``

        Posts the opposite entry. Only transactions you posted can be reversed here; sales and stock are reversed
        where they were made. Free.

        Sends an Idempotency-Key: yours from ``idempotency_key``, or a new one made for this call.
        """
        return self._runtime.call("POST", f"/v1/atlas/merchants/{_q(id)}/transactions/{_q(ref)}/reverse", query=extra_query, body=body, idempotency="optional", idempotency_key=idempotency_key, retry_safe=True)


class ConnectApi:
    """Connect with TaxStreem: act for businesses that connected your app."""

    def __init__(self, runtime: "TaxStreemRuntime") -> None:
        self._runtime = runtime

    def list_connections(self, query: Optional[Mapping[str, Any]] = None, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        List your connections. ``GET /v1/connect/connections``

        The businesses connected to your apps, the active ones unless all=true. Free.
        """
        return self._runtime.call("GET", f"/v1/connect/connections", query={**(query or {}), **(extra_query or {})}, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def disconnect(self, id: Union[str, int], *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Disconnect. ``DELETE /v1/connect/connections/{id}``

        Ends the connection from your side. The owner can also end it in TaxStreem, under Settings, Connected apps.
        Free.
        """
        return self._runtime.call("DELETE", f"/v1/connect/connections/{_q(id)}", query=extra_query, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=False)

    def get_connection(self, id: Union[str, int], *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Get a connection. ``GET /v1/connect/connections/{id}``

        Free.
        """
        return self._runtime.call("GET", f"/v1/connect/connections/{_q(id)}", query=extra_query, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def list_bills(self, id: Union[str, int], query: Optional[Mapping[str, Any]] = None, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        List bills. ``GET /v1/connect/connections/{id}/bills``

        Newest first. Needs books.read. Free.
        """
        return self._runtime.call("GET", f"/v1/connect/connections/{_q(id)}/bills", query={**(query or {}), **(extra_query or {})}, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def create_bill(self, id: Union[str, int], body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Enter a bill. ``POST /v1/connect/connections/{id}/bills``

        A supplier's bill in the business's books. Needs records.write. Charged atlas.transaction once; a repeat with
        the same Idempotency-Key is not charged again.

        Priced as: atlas.transaction.

        Sends an Idempotency-Key: yours from ``idempotency_key``, or a new one made for this call.
        """
        return self._runtime.call("POST", f"/v1/connect/connections/{_q(id)}/bills", query=extra_query, body=body, idempotency="optional", idempotency_key=idempotency_key, retry_safe=True)

    def get_bill(self, id: Union[str, int], bill_id: Union[str, int], *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Get a bill. ``GET /v1/connect/connections/{id}/bills/{billId}``

        Needs books.read. Free.
        """
        return self._runtime.call("GET", f"/v1/connect/connections/{_q(id)}/bills/{_q(bill_id)}", query=extra_query, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def pay_bill(self, id: Union[str, int], bill_id: Union[str, int], body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Pay a bill. ``POST /v1/connect/connections/{id}/bills/{billId}/payments``

        From the business's wallet (the default) or a record of a bank payment. Needs money.move. When the business
        approves payments, the payment waits for that approval.

        Sends an Idempotency-Key: yours from ``idempotency_key``, or a new one made for this call.
        """
        return self._runtime.call("POST", f"/v1/connect/connections/{_q(id)}/bills/{_q(bill_id)}/payments", query=extra_query, body=body, idempotency="optional", idempotency_key=idempotency_key, retry_safe=True)

    def business(self, id: Union[str, int], *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        The business. ``GET /v1/connect/connections/{id}/business``

        Its name, Tax ID, contacts and VAT settings. Any permission. Free.
        """
        return self._runtime.call("GET", f"/v1/connect/connections/{_q(id)}/business", query=extra_query, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def financial_statements(self, id: Union[str, int], body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Financial statements. ``POST /v1/connect/connections/{id}/financial-statements``

        The full set for the period: financial position, profit or loss, changes in equity, cash flows and notes, with
        the tax computation. Needs books.read. Charged atlas.financial_statements.

        Priced as: atlas.financial_statements.
        """
        return self._runtime.call("POST", f"/v1/connect/connections/{_q(id)}/financial-statements", query=extra_query, body=body, idempotency="none", idempotency_key=idempotency_key, retry_safe=False)

    def list_invoices(self, id: Union[str, int], query: Optional[Mapping[str, Any]] = None, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        List invoices. ``GET /v1/connect/connections/{id}/invoices``

        Newest first. Needs books.read. Free.
        """
        return self._runtime.call("GET", f"/v1/connect/connections/{_q(id)}/invoices", query={**(query or {}), **(extra_query or {})}, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def create_invoice(self, id: Union[str, int], body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Raise an invoice. ``POST /v1/connect/connections/{id}/invoices``

        Issued in the business's books, with VAT worked out line by line. Needs records.write. Charged
        atlas.transaction once; a repeat with the same Idempotency-Key is not charged again.

        Priced as: atlas.transaction.

        Sends an Idempotency-Key: yours from ``idempotency_key``, or a new one made for this call.
        """
        return self._runtime.call("POST", f"/v1/connect/connections/{_q(id)}/invoices", query=extra_query, body=body, idempotency="optional", idempotency_key=idempotency_key, retry_safe=True)

    def get_invoice(self, id: Union[str, int], invoice_id: Union[str, int], *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Get an invoice. ``GET /v1/connect/connections/{id}/invoices/{invoiceId}``

        Needs books.read. Free.
        """
        return self._runtime.call("GET", f"/v1/connect/connections/{_q(id)}/invoices/{_q(invoice_id)}", query=extra_query, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def create_payout(self, id: Union[str, int], body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Send a payout. ``POST /v1/connect/connections/{id}/payouts``

        Money out of the business's wallet: a withdrawal to its own bank account, an expense paid to someone, or a
        refund to a customer. Needs money.move. When the business approves payments, it waits for that approval.

        Sends an Idempotency-Key: yours from ``idempotency_key``, or a new one made for this call.
        """
        return self._runtime.call("POST", f"/v1/connect/connections/{_q(id)}/payouts", query=extra_query, body=body, idempotency="optional", idempotency_key=idempotency_key, retry_safe=True)

    def get_payout(self, id: Union[str, int], payout_id: Union[str, int], *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Get a payout. ``GET /v1/connect/connections/{id}/payouts/{payoutId}``

        Needs money.move. Free.
        """
        return self._runtime.call("GET", f"/v1/connect/connections/{_q(id)}/payouts/{_q(payout_id)}", query=extra_query, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def report(self, id: Union[str, int], report: Union[str, int], query: Optional[Mapping[str, Any]] = None, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        A ledger report. ``GET /v1/connect/connections/{id}/reports/{report}``

        Needs books.read. The ledger reports are free; management (the management accounts, month by month) is charged
        atlas.management_report.

        Priced as: atlas.management_report.
        """
        return self._runtime.call("GET", f"/v1/connect/connections/{_q(id)}/reports/{_q(report)}", query={**(query or {}), **(extra_query or {})}, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def request_return(self, id: Union[str, int], body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Ask to file a VAT or WHT return. ``POST /v1/connect/connections/{id}/returns``

        The return for a month waits in the owner's approvals in TaxStreem. Once the owner approves it, Flux files it
        on the NRS portal. Needs tax.file. flux.return is held from your wallet now, taken once the return is filed,
        and released if it is refused or fails. Read the return to see where it stands.

        Priced as: flux.return.

        Sends an Idempotency-Key: yours from ``idempotency_key``, or a new one made for this call.
        """
        return self._runtime.call("POST", f"/v1/connect/connections/{_q(id)}/returns", query=extra_query, body=body, idempotency="optional", idempotency_key=idempotency_key, retry_safe=True)

    def get_return(self, id: Union[str, int], return_id: Union[str, int], *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Where a return stands. ``GET /v1/connect/connections/{id}/returns/{returnId}``

        waiting_for_approval, refused, cancelled, filing, filed or failed. The read that first sees it filed takes the
        held price, and shows charged.

        Priced as: flux.return.
        """
        return self._runtime.call("GET", f"/v1/connect/connections/{_q(id)}/returns/{_q(return_id)}", query=extra_query, body=None, idempotency="none", idempotency_key=idempotency_key, retry_safe=True)

    def token(self, body: Any, *, idempotency_key: Optional[str] = None, extra_query: Optional[Mapping[str, Any]] = None) -> Any:
        """
        Exchange the code for a connection. ``POST /v1/connect/token``

        When the owner approves your app, TaxStreem sends them back to your redirect address with ?code=…&state=….
        Send that code here, with the same redirectUri, within 10 minutes. A code works once. Check state against the
        one you sent before you use the code. Free.
        """
        return self._runtime.call("POST", f"/v1/connect/token", query=extra_query, body=body, idempotency="none", idempotency_key=idempotency_key, retry_safe=False)


#: Every endpoint, for tools and tests: product, method name, HTTP method and path.
OPERATIONS = [
    {
        "operation_id": "fluxCitSingle",
        "product": "flux",
        "method": "cit_single",
        "http_method": "POST",
        "path": "/v1/flux/cit-filing/single"
    },
    {
        "operation_id": "fluxCompanyAnnualReturns",
        "product": "flux",
        "method": "company_annual_returns",
        "http_method": "POST",
        "path": "/v1/flux/company-filing/annual-returns"
    },
    {
        "operation_id": "fluxCompanyOperation",
        "product": "flux",
        "method": "company_operation",
        "http_method": "POST",
        "path": "/v1/flux/company-filing/operations"
    },
    {
        "operation_id": "fluxCompanyPaye",
        "product": "flux",
        "method": "company_paye",
        "http_method": "POST",
        "path": "/v1/flux/company-filing/paye"
    },
    {
        "operation_id": "fluxCompanyWht",
        "product": "flux",
        "method": "company_wht",
        "http_method": "POST",
        "path": "/v1/flux/company-filing/wht"
    },
    {
        "operation_id": "fluxPitBatch",
        "product": "flux",
        "method": "pit_batch",
        "http_method": "POST",
        "path": "/v1/flux/pit-filing/batch"
    },
    {
        "operation_id": "fluxPitOperation",
        "product": "flux",
        "method": "pit_operation",
        "http_method": "POST",
        "path": "/v1/flux/pit-filing/operations"
    },
    {
        "operation_id": "fluxPitSingle",
        "product": "flux",
        "method": "pit_single",
        "http_method": "POST",
        "path": "/v1/flux/pit-filing/single"
    },
    {
        "operation_id": "fluxTaxProfileRead",
        "product": "flux",
        "method": "tax_profile_read",
        "http_method": "POST",
        "path": "/v1/flux/tax-profile"
    },
    {
        "operation_id": "fluxTaxProfileGet",
        "product": "flux",
        "method": "tax_profile_get",
        "http_method": "GET",
        "path": "/v1/flux/tax-profile/{filerRef}"
    },
    {
        "operation_id": "fluxValidateRc",
        "product": "flux",
        "method": "validate_rc",
        "http_method": "GET",
        "path": "/v1/flux/validate/rc/{rc}"
    },
    {
        "operation_id": "fluxValidateTaxId",
        "product": "flux",
        "method": "validate_tax_id",
        "http_method": "GET",
        "path": "/v1/flux/validate/taxid/{taxId}"
    },
    {
        "operation_id": "fluxVatBatch",
        "product": "flux",
        "method": "vat_batch",
        "http_method": "POST",
        "path": "/v1/flux/vat-filing/batch"
    },
    {
        "operation_id": "fluxVatSingle",
        "product": "flux",
        "method": "vat_single",
        "http_method": "POST",
        "path": "/v1/flux/vat-filing/single"
    },
    {
        "operation_id": "fluxWhtBatch",
        "product": "flux",
        "method": "wht_batch",
        "http_method": "POST",
        "path": "/v1/flux/wht-filing/batch"
    },
    {
        "operation_id": "fluxWhtSingle",
        "product": "flux",
        "method": "wht_single",
        "http_method": "POST",
        "path": "/v1/flux/wht-filing/single"
    },
    {
        "operation_id": "numenCitCompute",
        "product": "numen",
        "method": "cit_compute",
        "http_method": "POST",
        "path": "/v1/numen/cit/compute"
    },
    {
        "operation_id": "numenCitComputeBatch",
        "product": "numen",
        "method": "cit_compute_batch",
        "http_method": "POST",
        "path": "/v1/numen/cit/compute/batch"
    },
    {
        "operation_id": "numenCitGet",
        "product": "numen",
        "method": "cit_get",
        "http_method": "GET",
        "path": "/v1/numen/cit/compute/{computationId}"
    },
    {
        "operation_id": "numenPitPack",
        "product": "numen",
        "method": "pit_pack",
        "http_method": "POST",
        "path": "/v1/numen/pit/filing-pack"
    },
    {
        "operation_id": "numenGetPitPack",
        "product": "numen",
        "method": "get_pit_pack",
        "http_method": "GET",
        "path": "/v1/numen/pit/filing-pack/{packId}"
    },
    {
        "operation_id": "numenPitCategories",
        "product": "numen",
        "method": "pit_categories",
        "http_method": "PATCH",
        "path": "/v1/numen/pit/filing-pack/{packId}/categories"
    },
    {
        "operation_id": "numenTreatBatch",
        "product": "numen",
        "method": "treat_batch",
        "http_method": "POST",
        "path": "/v1/numen/transaction-tax-treatment/batch"
    },
    {
        "operation_id": "numenBatchStatus",
        "product": "numen",
        "method": "batch_status",
        "http_method": "GET",
        "path": "/v1/numen/transaction-tax-treatment/batch/{job_id}/status"
    },
    {
        "operation_id": "numenTreatSingle",
        "product": "numen",
        "method": "treat_single",
        "http_method": "POST",
        "path": "/v1/numen/transaction-tax-treatment/single"
    },
    {
        "operation_id": "prismAnalyzeBatch",
        "product": "prism",
        "method": "analyze_batch",
        "http_method": "POST",
        "path": "/v1/prism/invoice-analyze/batch"
    },
    {
        "operation_id": "prismBatchStatus",
        "product": "prism",
        "method": "batch_status",
        "http_method": "GET",
        "path": "/v1/prism/invoice-analyze/batch/{job_id}/status"
    },
    {
        "operation_id": "prismAnalyzeSingle",
        "product": "prism",
        "method": "analyze_single",
        "http_method": "POST",
        "path": "/v1/prism/invoice-analyze/single"
    },
    {
        "operation_id": "prismTreatmentBatch",
        "product": "prism",
        "method": "treatment_batch",
        "http_method": "POST",
        "path": "/v1/prism/invoice-treatment/batch"
    },
    {
        "operation_id": "prismTreatmentSingle",
        "product": "prism",
        "method": "treatment_single",
        "http_method": "POST",
        "path": "/v1/prism/invoice-treatment/single"
    },
    {
        "operation_id": "prismTreatmentStatus",
        "product": "prism",
        "method": "treatment_status",
        "http_method": "GET",
        "path": "/v1/prism/invoice-treatment/{job_id}/status"
    },
    {
        "operation_id": "einvoicingEntities",
        "product": "einvoicing",
        "method": "entities",
        "http_method": "GET",
        "path": "/v1/einvoicing/entities"
    },
    {
        "operation_id": "einvoicingEntity",
        "product": "einvoicing",
        "method": "entity",
        "http_method": "GET",
        "path": "/v1/einvoicing/entities/{id}"
    },
    {
        "operation_id": "einvoicingSearchInvoices",
        "product": "einvoicing",
        "method": "search_invoices",
        "http_method": "GET",
        "path": "/v1/einvoicing/invoices"
    },
    {
        "operation_id": "einvoicingSignInvoice",
        "product": "einvoicing",
        "method": "sign_invoice",
        "http_method": "POST",
        "path": "/v1/einvoicing/invoices/sign"
    },
    {
        "operation_id": "einvoicingValidateInvoice",
        "product": "einvoicing",
        "method": "validate_invoice",
        "http_method": "POST",
        "path": "/v1/einvoicing/invoices/validate"
    },
    {
        "operation_id": "einvoicingConfirmInvoice",
        "product": "einvoicing",
        "method": "confirm_invoice",
        "http_method": "GET",
        "path": "/v1/einvoicing/invoices/{irn}/confirm"
    },
    {
        "operation_id": "einvoicingDownloadInvoice",
        "product": "einvoicing",
        "method": "download_invoice",
        "http_method": "GET",
        "path": "/v1/einvoicing/invoices/{irn}/download"
    },
    {
        "operation_id": "einvoicingUpdatePayment",
        "product": "einvoicing",
        "method": "update_payment",
        "http_method": "PATCH",
        "path": "/v1/einvoicing/invoices/{irn}/payment"
    },
    {
        "operation_id": "einvoicingPaymentQr",
        "product": "einvoicing",
        "method": "payment_qr",
        "http_method": "POST",
        "path": "/v1/einvoicing/invoices/{irn}/payment-qr"
    },
    {
        "operation_id": "einvoicingQr",
        "product": "einvoicing",
        "method": "qr",
        "http_method": "POST",
        "path": "/v1/einvoicing/invoices/{irn}/qr"
    },
    {
        "operation_id": "einvoicingConfirmTransmission",
        "product": "einvoicing",
        "method": "confirm_transmission",
        "http_method": "PATCH",
        "path": "/v1/einvoicing/invoices/{irn}/transmit"
    },
    {
        "operation_id": "einvoicingTransmit",
        "product": "einvoicing",
        "method": "transmit",
        "http_method": "POST",
        "path": "/v1/einvoicing/invoices/{irn}/transmit"
    },
    {
        "operation_id": "einvoicingMakeIrn",
        "product": "einvoicing",
        "method": "make_irn",
        "http_method": "POST",
        "path": "/v1/einvoicing/irn"
    },
    {
        "operation_id": "einvoicingValidateIrn",
        "product": "einvoicing",
        "method": "validate_irn",
        "http_method": "POST",
        "path": "/v1/einvoicing/irn/validate"
    },
    {
        "operation_id": "einvoicingListMerchants",
        "product": "einvoicing",
        "method": "list_merchants",
        "http_method": "GET",
        "path": "/v1/einvoicing/merchants"
    },
    {
        "operation_id": "einvoicingCreateMerchant",
        "product": "einvoicing",
        "method": "create_merchant",
        "http_method": "POST",
        "path": "/v1/einvoicing/merchants"
    },
    {
        "operation_id": "einvoicingRemoveMerchant",
        "product": "einvoicing",
        "method": "remove_merchant",
        "http_method": "DELETE",
        "path": "/v1/einvoicing/merchants/{id}"
    },
    {
        "operation_id": "einvoicingGetMerchant",
        "product": "einvoicing",
        "method": "get_merchant",
        "http_method": "GET",
        "path": "/v1/einvoicing/merchants/{id}"
    },
    {
        "operation_id": "einvoicingUpdateMerchant",
        "product": "einvoicing",
        "method": "update_merchant",
        "http_method": "PATCH",
        "path": "/v1/einvoicing/merchants/{id}"
    },
    {
        "operation_id": "einvoicingVatPostPayment",
        "product": "einvoicing",
        "method": "vat_post_payment",
        "http_method": "POST",
        "path": "/v1/einvoicing/reports/vat-postpayment"
    },
    {
        "operation_id": "einvoicingResources",
        "product": "einvoicing",
        "method": "resources",
        "http_method": "GET",
        "path": "/v1/einvoicing/resources/{list}"
    },
    {
        "operation_id": "einvoicingLookupTin",
        "product": "einvoicing",
        "method": "lookup_tin",
        "http_method": "GET",
        "path": "/v1/einvoicing/transmit/lookup/tin/{tin}"
    },
    {
        "operation_id": "einvoicingLookupIrn",
        "product": "einvoicing",
        "method": "lookup_irn",
        "http_method": "GET",
        "path": "/v1/einvoicing/transmit/lookup/{irn}"
    },
    {
        "operation_id": "pitListSessions",
        "product": "pit",
        "method": "list_sessions",
        "http_method": "GET",
        "path": "/v1/pit/sessions"
    },
    {
        "operation_id": "pitCreateSession",
        "product": "pit",
        "method": "create_session",
        "http_method": "POST",
        "path": "/v1/pit/sessions"
    },
    {
        "operation_id": "pitGetSession",
        "product": "pit",
        "method": "get_session",
        "http_method": "GET",
        "path": "/v1/pit/sessions/{id}"
    },
    {
        "operation_id": "pitCancelSession",
        "product": "pit",
        "method": "cancel_session",
        "http_method": "POST",
        "path": "/v1/pit/sessions/{id}/cancel"
    },
    {
        "operation_id": "pitSessionLink",
        "product": "pit",
        "method": "session_link",
        "http_method": "POST",
        "path": "/v1/pit/sessions/{id}/link"
    },
    {
        "operation_id": "countevListMerchants",
        "product": "countev",
        "method": "list_merchants",
        "http_method": "GET",
        "path": "/v1/countev/merchants"
    },
    {
        "operation_id": "countevCreateMerchant",
        "product": "countev",
        "method": "create_merchant",
        "http_method": "POST",
        "path": "/v1/countev/merchants"
    },
    {
        "operation_id": "countevGetMerchant",
        "product": "countev",
        "method": "get_merchant",
        "http_method": "GET",
        "path": "/v1/countev/merchants/{id}"
    },
    {
        "operation_id": "countevUpdateMerchant",
        "product": "countev",
        "method": "update_merchant",
        "http_method": "PATCH",
        "path": "/v1/countev/merchants/{id}"
    },
    {
        "operation_id": "countevListItems",
        "product": "countev",
        "method": "list_items",
        "http_method": "GET",
        "path": "/v1/countev/merchants/{id}/items"
    },
    {
        "operation_id": "countevCreateItem",
        "product": "countev",
        "method": "create_item",
        "http_method": "POST",
        "path": "/v1/countev/merchants/{id}/items"
    },
    {
        "operation_id": "countevGetItem",
        "product": "countev",
        "method": "get_item",
        "http_method": "GET",
        "path": "/v1/countev/merchants/{id}/items/{itemId}"
    },
    {
        "operation_id": "countevUpdateItem",
        "product": "countev",
        "method": "update_item",
        "http_method": "PATCH",
        "path": "/v1/countev/merchants/{id}/items/{itemId}"
    },
    {
        "operation_id": "countevOpeningStock",
        "product": "countev",
        "method": "opening_stock",
        "http_method": "POST",
        "path": "/v1/countev/merchants/{id}/items/{itemId}/opening-stock"
    },
    {
        "operation_id": "countevListLocations",
        "product": "countev",
        "method": "list_locations",
        "http_method": "GET",
        "path": "/v1/countev/merchants/{id}/locations"
    },
    {
        "operation_id": "countevCreateLocation",
        "product": "countev",
        "method": "create_location",
        "http_method": "POST",
        "path": "/v1/countev/merchants/{id}/locations"
    },
    {
        "operation_id": "countevUpdateLocation",
        "product": "countev",
        "method": "update_location",
        "http_method": "PATCH",
        "path": "/v1/countev/merchants/{id}/locations/{locationId}"
    },
    {
        "operation_id": "countevReport",
        "product": "countev",
        "method": "report",
        "http_method": "GET",
        "path": "/v1/countev/merchants/{id}/reports/{report}"
    },
    {
        "operation_id": "countevListSales",
        "product": "countev",
        "method": "list_sales",
        "http_method": "GET",
        "path": "/v1/countev/merchants/{id}/sales"
    },
    {
        "operation_id": "countevCreateSale",
        "product": "countev",
        "method": "create_sale",
        "http_method": "POST",
        "path": "/v1/countev/merchants/{id}/sales"
    },
    {
        "operation_id": "countevGetSale",
        "product": "countev",
        "method": "get_sale",
        "http_method": "GET",
        "path": "/v1/countev/merchants/{id}/sales/{saleId}"
    },
    {
        "operation_id": "countevReturnSale",
        "product": "countev",
        "method": "return_sale",
        "http_method": "POST",
        "path": "/v1/countev/merchants/{id}/sales/{saleId}/returns"
    },
    {
        "operation_id": "countevVoidSale",
        "product": "countev",
        "method": "void_sale",
        "http_method": "POST",
        "path": "/v1/countev/merchants/{id}/sales/{saleId}/void"
    },
    {
        "operation_id": "countevStockLevels",
        "product": "countev",
        "method": "stock_levels",
        "http_method": "GET",
        "path": "/v1/countev/merchants/{id}/stock"
    },
    {
        "operation_id": "countevAdjustStock",
        "product": "countev",
        "method": "adjust_stock",
        "http_method": "POST",
        "path": "/v1/countev/merchants/{id}/stock/adjustments"
    },
    {
        "operation_id": "countevStockMovements",
        "product": "countev",
        "method": "stock_movements",
        "http_method": "GET",
        "path": "/v1/countev/merchants/{id}/stock/movements"
    },
    {
        "operation_id": "countevReceiveStock",
        "product": "countev",
        "method": "receive_stock",
        "http_method": "POST",
        "path": "/v1/countev/merchants/{id}/stock/receipts"
    },
    {
        "operation_id": "countevTransferStock",
        "product": "countev",
        "method": "transfer_stock",
        "http_method": "POST",
        "path": "/v1/countev/merchants/{id}/stock/transfers"
    },
    {
        "operation_id": "countevGetTransfer",
        "product": "countev",
        "method": "get_transfer",
        "http_method": "GET",
        "path": "/v1/countev/merchants/{id}/stock/transfers/{transferId}"
    },
    {
        "operation_id": "countevReceiveTransfer",
        "product": "countev",
        "method": "receive_transfer",
        "http_method": "POST",
        "path": "/v1/countev/merchants/{id}/stock/transfers/{transferId}/receive"
    },
    {
        "operation_id": "countevListTills",
        "product": "countev",
        "method": "list_tills",
        "http_method": "GET",
        "path": "/v1/countev/merchants/{id}/tills"
    },
    {
        "operation_id": "countevCreateTill",
        "product": "countev",
        "method": "create_till",
        "http_method": "POST",
        "path": "/v1/countev/merchants/{id}/tills"
    },
    {
        "operation_id": "countevRemoveTill",
        "product": "countev",
        "method": "remove_till",
        "http_method": "DELETE",
        "path": "/v1/countev/merchants/{id}/tills/{tillId}"
    },
    {
        "operation_id": "countevUpdateTill",
        "product": "countev",
        "method": "update_till",
        "http_method": "PATCH",
        "path": "/v1/countev/merchants/{id}/tills/{tillId}"
    },
    {
        "operation_id": "atlasListMerchants",
        "product": "atlas",
        "method": "list_merchants",
        "http_method": "GET",
        "path": "/v1/atlas/merchants"
    },
    {
        "operation_id": "atlasCreateMerchant",
        "product": "atlas",
        "method": "create_merchant",
        "http_method": "POST",
        "path": "/v1/atlas/merchants"
    },
    {
        "operation_id": "atlasGetMerchant",
        "product": "atlas",
        "method": "get_merchant",
        "http_method": "GET",
        "path": "/v1/atlas/merchants/{id}"
    },
    {
        "operation_id": "atlasUpdateMerchant",
        "product": "atlas",
        "method": "update_merchant",
        "http_method": "PATCH",
        "path": "/v1/atlas/merchants/{id}"
    },
    {
        "operation_id": "atlasAccounts",
        "product": "atlas",
        "method": "accounts",
        "http_method": "GET",
        "path": "/v1/atlas/merchants/{id}/accounts"
    },
    {
        "operation_id": "atlasCreateAccount",
        "product": "atlas",
        "method": "create_account",
        "http_method": "POST",
        "path": "/v1/atlas/merchants/{id}/accounts"
    },
    {
        "operation_id": "atlasFinancialStatements",
        "product": "atlas",
        "method": "financial_statements",
        "http_method": "POST",
        "path": "/v1/atlas/merchants/{id}/reports/financial-statements"
    },
    {
        "operation_id": "atlasManagementReport",
        "product": "atlas",
        "method": "management_report",
        "http_method": "POST",
        "path": "/v1/atlas/merchants/{id}/reports/management"
    },
    {
        "operation_id": "atlasReport",
        "product": "atlas",
        "method": "report",
        "http_method": "GET",
        "path": "/v1/atlas/merchants/{id}/reports/{report}"
    },
    {
        "operation_id": "atlasPostTransaction",
        "product": "atlas",
        "method": "post_transaction",
        "http_method": "POST",
        "path": "/v1/atlas/merchants/{id}/transactions"
    },
    {
        "operation_id": "atlasGetTransaction",
        "product": "atlas",
        "method": "get_transaction",
        "http_method": "GET",
        "path": "/v1/atlas/merchants/{id}/transactions/{ref}"
    },
    {
        "operation_id": "atlasReverseTransaction",
        "product": "atlas",
        "method": "reverse_transaction",
        "http_method": "POST",
        "path": "/v1/atlas/merchants/{id}/transactions/{ref}/reverse"
    },
    {
        "operation_id": "connectListConnections",
        "product": "connect",
        "method": "list_connections",
        "http_method": "GET",
        "path": "/v1/connect/connections"
    },
    {
        "operation_id": "connectDisconnect",
        "product": "connect",
        "method": "disconnect",
        "http_method": "DELETE",
        "path": "/v1/connect/connections/{id}"
    },
    {
        "operation_id": "connectGetConnection",
        "product": "connect",
        "method": "get_connection",
        "http_method": "GET",
        "path": "/v1/connect/connections/{id}"
    },
    {
        "operation_id": "connectListBills",
        "product": "connect",
        "method": "list_bills",
        "http_method": "GET",
        "path": "/v1/connect/connections/{id}/bills"
    },
    {
        "operation_id": "connectCreateBill",
        "product": "connect",
        "method": "create_bill",
        "http_method": "POST",
        "path": "/v1/connect/connections/{id}/bills"
    },
    {
        "operation_id": "connectGetBill",
        "product": "connect",
        "method": "get_bill",
        "http_method": "GET",
        "path": "/v1/connect/connections/{id}/bills/{billId}"
    },
    {
        "operation_id": "connectPayBill",
        "product": "connect",
        "method": "pay_bill",
        "http_method": "POST",
        "path": "/v1/connect/connections/{id}/bills/{billId}/payments"
    },
    {
        "operation_id": "connectBusiness",
        "product": "connect",
        "method": "business",
        "http_method": "GET",
        "path": "/v1/connect/connections/{id}/business"
    },
    {
        "operation_id": "connectFinancialStatements",
        "product": "connect",
        "method": "financial_statements",
        "http_method": "POST",
        "path": "/v1/connect/connections/{id}/financial-statements"
    },
    {
        "operation_id": "connectListInvoices",
        "product": "connect",
        "method": "list_invoices",
        "http_method": "GET",
        "path": "/v1/connect/connections/{id}/invoices"
    },
    {
        "operation_id": "connectCreateInvoice",
        "product": "connect",
        "method": "create_invoice",
        "http_method": "POST",
        "path": "/v1/connect/connections/{id}/invoices"
    },
    {
        "operation_id": "connectGetInvoice",
        "product": "connect",
        "method": "get_invoice",
        "http_method": "GET",
        "path": "/v1/connect/connections/{id}/invoices/{invoiceId}"
    },
    {
        "operation_id": "connectCreatePayout",
        "product": "connect",
        "method": "create_payout",
        "http_method": "POST",
        "path": "/v1/connect/connections/{id}/payouts"
    },
    {
        "operation_id": "connectGetPayout",
        "product": "connect",
        "method": "get_payout",
        "http_method": "GET",
        "path": "/v1/connect/connections/{id}/payouts/{payoutId}"
    },
    {
        "operation_id": "connectReport",
        "product": "connect",
        "method": "report",
        "http_method": "GET",
        "path": "/v1/connect/connections/{id}/reports/{report}"
    },
    {
        "operation_id": "connectRequestReturn",
        "product": "connect",
        "method": "request_return",
        "http_method": "POST",
        "path": "/v1/connect/connections/{id}/returns"
    },
    {
        "operation_id": "connectGetReturn",
        "product": "connect",
        "method": "get_return",
        "http_method": "GET",
        "path": "/v1/connect/connections/{id}/returns/{returnId}"
    },
    {
        "operation_id": "connectToken",
        "product": "connect",
        "method": "token",
        "http_method": "POST",
        "path": "/v1/connect/token"
    }
]
