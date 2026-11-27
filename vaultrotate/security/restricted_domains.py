from dataclasses import dataclass
from types import MappingProxyType

from vaultrotate.core.account_classification import (
    AccountCategory,
    ClassificationSource,
    AccountClassification,
    RESTRICTED_CATEGORIES,
)

from vaultrotate.security.secure_url import (
    SecureURLError,
    normalize_hostname,
    normalize_origin,
)


# Mandatory restricted domain registry.
#
# This is a conservative starting registry,
# not a comprehensive directory of sensitive services.
#
# Absence from this registry never authorizes automation.

RESTRICTED_DOMAINS = MappingProxyType({

    # Banking
    AccountCategory.BANKING: frozenset({
        "chase.com",
        "bankofamerica.com",
        "wellsfargo.com",
        "citibank.com",
        "citi.com",
        "capitalone.com",
        "usbank.com",
        "pnc.com",
        "truist.com",
        "td.com",
        "tdbank.com",
        "citizensbank.com",
        "ally.com",
        "sofi.com",
        "chime.com",
        "huntington.com",
        "regions.com",
        "53.com",
        "key.com",
        "santanderbank.com",
        "morganstanley.com",
        "hsbc.com",
        "barclays.com",
        "lloydsbank.com",
        "natwest.com",
        "rbc.com",
        "scotiabank.com",
        "bmo.com",
        "cibc.com",
        "bankofchina.com",
    }),

    # Credit unions
    AccountCategory.CREDIT_UNION: frozenset({
        "navyfederal.org",
        "penfed.org",
        "alliantcreditunion.org",
        "schoolsfirstfcu.org",
        "firsttechfed.com",
        "becu.org",
        "suncoastcreditunion.com",
        "psecu.com",
        "members1st.org",
    }),

    # Credit cards
    AccountCategory.CREDIT_CARD: frozenset({
        "americanexpress.com",
        "discover.com",
        "synchrony.com",
        "mycreditcard.mobi",
    }),

    # Financial services
    AccountCategory.FINANCIAL_SERVICES: frozenset({
        "experian.com",
        "equifax.com",
        "transunion.com",
        "creditkarma.com",
        "annualcreditreport.com",
        "affirm.com",
        "klarna.com",
        "afterpay.com",
        "lendingclub.com",
        "rocketmortgage.com",
        "quicken.com",
        "plaid.com",
    }),

    # Investments and brokerage
    AccountCategory.INVESTMENT: frozenset({
        "fidelity.com",
        "vanguard.com",
        "schwab.com",
        "etrade.com",
        "robinhood.com",
        "webull.com",
        "interactivebrokers.com",
        "betterment.com",
        "wealthfront.com",
        "acorns.com",
        "public.com",
        "merrilledge.com",
    }),

    # Cryptocurrency
    AccountCategory.CRYPTOCURRENCY: frozenset({
        "coinbase.com",
        "kraken.com",
        "binance.com",
        "binance.us",
        "crypto.com",
        "gemini.com",
        "bitstamp.net",
        "kucoin.com",
        "okx.com",
        "bybit.com",
        "metamask.io",
        "trustwallet.com",
        "ledger.com",
        "trezor.io",
        "exodus.com",
        "blockchain.com",
    }),

    # Payment services
    AccountCategory.PAYMENT_PROCESSOR: frozenset({
        "paypal.com",
        "venmo.com",
        "cash.app",
        "cashapp.com",
        "stripe.com",
        "squareup.com",
        "wise.com",
        "zellepay.com",
        "westernunion.com",
        "moneygram.com",
        "payoneer.com",
        "skrill.com",
        "neteller.com",
    }),

    # Retirement
    AccountCategory.RETIREMENT: frozenset({
        "empower.com",
        "principal.com",
        "tiaa.org",
        "ascensus.com",
        "troweprice.com",
    }),

    # Government
    AccountCategory.GOVERNMENT: frozenset({
        "usa.gov",
        "login.gov",
        "usps.com",
    }),

    # Tax services
    AccountCategory.TAX_SERVICES: frozenset({
        "irs.gov",
        "turbotax.com",
        "intuit.com",
        "hrblock.com",
        "taxact.com",
        "freetaxusa.com",
        "taxslayer.com",
        "jacksonhewitt.com",
    }),

    # Social Security
    AccountCategory.SOCIAL_SECURITY: frozenset({
        "ssa.gov",
        "socialsecurity.gov",
    }),

    # Government benefits
    AccountCategory.GOVERNMENT_BENEFITS: frozenset({
        "benefits.gov",
        "healthcare.gov",
        "medicare.gov",
        "medicaid.gov",
        "va.gov",
    }),

    # Military
    AccountCategory.MILITARY: frozenset({
        "army.mil",
        "navy.mil",
        "af.mil",
        "marines.mil",
        "spaceforce.mil",
        "militaryonesource.mil",
        "defense.gov",
    }),

    # Healthcare
    AccountCategory.HEALTHCARE: frozenset({
        "mychart.com",
        "epic.com",
        "myhealthrecord.com",
        "followmyhealth.com",
        "athenahealth.com",
        "healow.com",
        "patientfusion.com",
        "mayoclinic.org",
        "clevelandclinic.org",
        "kaiserpermanente.org",
        "kp.org",
        "upmc.com",
        "geisinger.org",
        "labcorp.com",
        "questdiagnostics.com",
        "cvs.com",
        "walgreens.com",
    }),

    # Health insurance
    AccountCategory.HEALTH_INSURANCE: frozenset({
        "aetna.com",
        "cigna.com",
        "uhc.com",
        "unitedhealthcare.com",
        "humana.com",
        "anthem.com",
        "bcbs.com",
        "highmark.com",
    }),

    # General insurance
    AccountCategory.INSURANCE: frozenset({
        "geico.com",
        "progressive.com",
        "statefarm.com",
        "allstate.com",
        "libertymutual.com",
        "nationwide.com",
        "farmers.com",
        "travelers.com",
        "usaa.com",
    }),

    # Life insurance
    AccountCategory.LIFE_INSURANCE: frozenset({
        "metlife.com",
        "newyorklife.com",
        "prudential.com",
        "northwesternmutual.com",
        "massmutual.com",
    }),

    # Legal services
    AccountCategory.LEGAL: frozenset({
        "legalzoom.com",
        "rocketlawyer.com",
        "clio.com",
    }),

    # Court services
    AccountCategory.COURT_SERVICES: frozenset({
        "uscourts.gov",
        "pacer.gov",
        "pacourts.us",
    }),

    # Identity verification
    AccountCategory.IDENTITY_VERIFICATION: frozenset({
        "id.me",
        "clearme.com",
        "verify.me",
        "jumio.com",
        "onfido.com",
        "persona.com",
        "withpersona.com",
    }),

    # Password managers
    AccountCategory.PASSWORD_MANAGER: frozenset({
        "1password.com",
        "bitwarden.com",
        "lastpass.com",
        "dashlane.com",
        "keepersecurity.com",
        "nordpass.com",
        "roboform.com",
        "enpass.io",
        "keepass.info",
        "proton.me",
        "protonpass.com",
    }),

    # Educational financial services
    AccountCategory.EDUCATIONAL_FINANCE: frozenset({
        "studentaid.gov",
        "fafsa.gov",
        "nelnet.com",
        "mohela.com",
        "aidvantage.com",
        "salliemae.com",
        "navient.com",
        "pheaa.org",
    }),

    # Critical infrastructure
    AccountCategory.CRITICAL_INFRASTRUCTURE: frozenset({
        "nerc.com",
        "epri.com",
        "pjm.com",
        "ercot.com",
        "nationalgrid.com",
    }),

})


# Conservative government namespace patterns.
#
# These are not an exhaustive global list.

GOVERNMENT_NAMESPACES = frozenset({
    "gov",
    "gov.uk",
    "gov.au",
    "gov.nz",
    "gov.ca",
    "gc.ca",
    "gov.in",
    "gov.sg",
    "gov.hk",
    "gov.za",
    "gov.br",
    "gov.cn",
    "gov.il",
    "gov.ie",
    "gov.ph",
    "gov.my",
    "gov.pk",
    "gov.ng",
    "gov.eg",
    "gov.sa",
    "gov.ae",
    "gouv.fr",
    "gouv.qc.ca",
    "gob.mx",
    "gob.es",
    "gob.ar",
    "gob.cl",
    "gob.pe",
    "go.jp",
    "go.kr",
    "go.id",
    "go.ke",
    "go.th",
    "gv.at",
    "bund.de",
    "admin.ch",
    "europa.eu",
})


MILITARY_NAMESPACES = frozenset({
    "mil",
    "mil.uk",
    "mil.br",
    "mil.in",
    "mod.uk",
})


class RestrictedDomainError(RuntimeError):
    pass


@dataclass(frozen=True)
class RestrictedDomainMatch:

    hostname: str

    matched_domain: str

    category: AccountCategory

    source: ClassificationSource


def _suffix_matches(hostname, suffix):

    return (
        hostname == suffix
        or hostname.endswith("." + suffix)
    )


def _build_domain_index():

    index = {}

    for category, domains in RESTRICTED_DOMAINS.items():

        if category not in RESTRICTED_CATEGORIES:

            raise RestrictedDomainError(
                "Invalid restricted domain category."
            )

        for domain in domains:

            try:

                normalized = normalize_hostname(domain)

            except SecureURLError:

                raise RestrictedDomainError(
                    "Invalid restricted domain."
                ) from None

            if normalized != domain:

                raise RestrictedDomainError(
                    "Noncanonical restricted domain."
                )

            if domain in index:

                raise RestrictedDomainError(
                    "Duplicate restricted domain."
                )

            index[domain] = category

    return MappingProxyType(index)


DOMAIN_INDEX = _build_domain_index()


def find_restricted_domain(hostname):

    hostname = normalize_hostname(hostname)

    labels = hostname.split(".")

    # Search the most specific registered
    # domain first.

    for position in range(len(labels)):

        candidate = ".".join(
            labels[position:]
        )

        category = DOMAIN_INDEX.get(candidate)

        if category is not None:

            return RestrictedDomainMatch(
                hostname=hostname,
                matched_domain=candidate,
                category=category,
                source=ClassificationSource.DOMAIN_REGISTRY,
            )

    # Military namespaces take precedence
    # over general government namespaces.

    for suffix in sorted(
        MILITARY_NAMESPACES,
        key=lambda value: (-len(value), value),
    ):

        if _suffix_matches(hostname, suffix):

            return RestrictedDomainMatch(
                hostname=hostname,
                matched_domain=suffix,
                category=AccountCategory.MILITARY,
                source=ClassificationSource.GOVERNMENT_NAMESPACE,
            )

    for suffix in sorted(
        GOVERNMENT_NAMESPACES,
        key=lambda value: (-len(value), value),
    ):

        if _suffix_matches(hostname, suffix):

            return RestrictedDomainMatch(
                hostname=hostname,
                matched_domain=suffix,
                category=AccountCategory.GOVERNMENT,
                source=ClassificationSource.GOVERNMENT_NAMESPACE,
            )

    return None


def is_restricted_hostname(hostname):

    return (
        find_restricted_domain(hostname)
        is not None
    )


def classify_website(
    url,
    *,
    user_restricted=False,
):

    if type(user_restricted) is not bool:

        raise RestrictedDomainError(
            "Invalid user restriction."
        )

    try:

        origin = normalize_origin(url)

    except SecureURLError:

        return AccountClassification(
            category=AccountCategory.UNKNOWN,
            source=ClassificationSource.UNKNOWN,
            user_restricted=user_restricted,
        )

    match = find_restricted_domain(
        origin.hostname
    )

    if match is not None:

        return AccountClassification(
            category=match.category,
            source=match.source,
            hostname=origin.hostname,
            user_restricted=user_restricted,
        )

    if user_restricted:

        return AccountClassification(
            category=AccountCategory.UNKNOWN,
            source=ClassificationSource.USER_RESTRICTION,
            hostname=origin.hostname,
            user_restricted=True,
        )

    # A registry miss never grants automation.

    return AccountClassification(
        category=AccountCategory.UNKNOWN,
        source=ClassificationSource.UNKNOWN,
        hostname=origin.hostname,
    )
