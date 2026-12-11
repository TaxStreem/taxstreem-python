"""
TaxStreem for Python: every endpoint of the TaxStreem API.

    import os
    from taxstreem import TaxStreem

    taxstreem = TaxStreem(os.environ["TAXSTREEM_API_KEY"], os.environ["TAXSTREEM_SHARED_SECRET"])
    company = taxstreem.flux.validate_rc("RC38931")

Products: flux, numen, prism, einvoicing, pit (hosted PIT), countev, atlas and connect. Method names follow the API
reference in snake_case; arguments are the path values, then the body (or the query for a GET), then keyword options.
"""
from taxstreem.runtime import TaxStreemConfig, TaxStreemRuntime, TaxStreemError
from taxstreem.services.encryption import EncryptionService, seal_login
from taxstreem.services.flux import FluxResource
from taxstreem.webhooks import verify_webhook
from taxstreem._generated import (
    AtlasApi,
    ConnectApi,
    CountevApi,
    EinvoicingApi,
    NumenApi,
    OPERATIONS,
    PitApi,
    PrismApi,
)
from taxstreem.interfaces.vat import (
    VatFilingItem,
    VatFilingPayload,
    VatFilingBatchPayload,
    FilingResponse,
    BatchFilingResponse,
)
from taxstreem.interfaces.wht import (
    WhtFilingItem,
    WhtFilingPayload,
    WhtFilingBatchPayload,
)

__all__ = [
    "TaxStreem",
    "TaxStreemConfig",
    "TaxStreemError",
    "seal_login",
    "verify_webhook",
    "OPERATIONS",
    # VAT
    "VatFilingItem",
    "VatFilingPayload",
    "VatFilingBatchPayload",
    "FilingResponse",
    "BatchFilingResponse",
    # WHT
    "WhtFilingItem",
    "WhtFilingPayload",
    "WhtFilingBatchPayload",
]


class TaxStreem:
    """
    The TaxStreem API.

    Args:
        api_key:        Your key: ``txsm_test_`` for test data (free), ``txsm_live_`` for real work.
        shared_secret:  Your shared secret, used to seal tax portal logins (Settings, Security in the portal).
        debug:          Logs each call's method, path and status at DEBUG level on the ``taxstreem`` logger.
        base_url:       The API's address. Test and live keys both use https://api.taxstreem.com.
        max_retries:    Retries for calls that are safe to repeat (reads, and calls with an idempotency key or a
                        filing id), on network failures, 429 and 5xx.
        timeout_s:      Gives up on one attempt after this many seconds.
    """

    flux: FluxResource
    numen: NumenApi
    prism: PrismApi
    einvoicing: EinvoicingApi
    pit: PitApi
    countev: CountevApi
    atlas: AtlasApi
    connect: ConnectApi
    encryption: EncryptionService

    def __init__(
        self,
        api_key: str,
        shared_secret: str = "",
        *,
        debug: bool = False,
        base_url: str = "https://api.taxstreem.com/v1",
        max_retries: int = 2,
        timeout_s: float = 60.0,
    ) -> None:
        if not api_key:
            raise ValueError("An API key is needed (txsm_test_... or txsm_live_...).")
        config = TaxStreemConfig(
            api_key=api_key,
            shared_secret=shared_secret,
            debug=debug,
            base_url=base_url,
            max_retries=max_retries,
            timeout_s=timeout_s,
        )
        self.runtime = TaxStreemRuntime(config)
        self.flux = FluxResource(self.runtime)
        self.numen = NumenApi(self.runtime)
        self.prism = PrismApi(self.runtime)
        self.einvoicing = EinvoicingApi(self.runtime)
        self.pit = PitApi(self.runtime)
        self.countev = CountevApi(self.runtime)
        self.atlas = AtlasApi(self.runtime)
        self.connect = ConnectApi(self.runtime)
        self.encryption = EncryptionService(shared_secret)

    def seal_login(self, login: dict) -> str:
        """Seals an NRS login ``{"email", "password"}`` or a LIRS login ``{"payerId", "password"}`` for a filing request."""
        return self.encryption.seal_login(login)

    @staticmethod
    def verify_webhook(raw_body, signature, secret: str) -> bool:
        """Checks a delivery's X-Webhook-Signature against the raw body and your webhook secret."""
        return verify_webhook(raw_body, signature, secret)
