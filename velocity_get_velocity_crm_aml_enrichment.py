from curl_cffi import requests


# --- Allowlists for selective output ---
VALID_SECTIONS = {
    "employmentTenure",
    "pepScreening",
    "sanctionsScreening",
    "riskAssessment",
    "complianceDocuments",
    "futureWriteCandidates",
}

VALID_FIELDS = {
    "employmentTenure.companyName",
    "employmentTenure.jobTitle",
    "employmentTenure.yearsAt",
    "employmentTenure.monthsAt",
    "employmentTenure.yearsInIndustry",
    "employmentTenure.monthsInIndustry",
    "employmentTenure.isCurrent",
    "pepScreening.isBorrowerPep",
    "pepScreening.documentStatus",
    "sanctionsScreening.scans",
    "sanctionsScreening.isBorrowerRemoved",
    "sanctionsScreening.createdUtc",
    "riskAssessment.riskRating",
    "riskAssessment.riskRatingLabel",
    "riskAssessment.riskRatingDescription",
    "riskAssessment.isPep",
    "riskAssessment.isPepInternational",
    "riskAssessment.isOccupationHighRisk",
    "riskAssessment.isNationalityHighRisk",
    "riskAssessment.hasVerifiedCreditBureau",
    "riskAssessment.hasVerifiedPhysicalId",
    "riskAssessment.hasVerifiedFinancialHistory",
    "riskAssessment.hasVerifiedInPerson",
    "riskAssessment.isDifficultToConfirmId",
    "riskAssessment.hasFastKeyIdv",
    "riskAssessment.hasBorrowerAppearedNervous",
    "riskAssessment.hasDifficultyExplainingAssets",
    "riskAssessment.hasFactsAboutBorrowerSuspicious",
    "riskAssessment.hasConcernsAboutIdVerification",
    "riskAssessment.hasSignedPepDeclaration",
    "riskAssessment.isActive",
    "riskAssessment.isSubjectPropertyHighRisk",
    "riskAssessment.needsSuspiciousTransactionReport",
    "riskAssessment.needsSuspiciousTerroristReport",
    "riskAssessment.hasSuspiciousLoanDocumentation",
    "riskAssessment.hasSuspiciousDownPaymentFunds",
    "riskAssessment.isBorrowerOnBehalfOfThirdParty",
    "riskAssessment.thirdPartyDetails",
    "riskAssessment.completedUtc",
    "riskAssessment.documentStatus",
    "complianceDocuments.borrowerPepDeclaration",
    "complianceDocuments.amlSanctionScreening",
    "complianceDocuments.borrowerRiskAssessment",
    "complianceDocuments.knowYourClient",
    "complianceDocuments.clientConsentForCredit",
}


def run(headers, user_input):
    """Fetch AML/compliance enrichment data for a loan's borrowers from Velocity internal APIs.
    Returns employment tenure, PEP screening, sanctions screening, and risk assessment
    fields not exposed by the official Velocity API.

    Supports selective output via sections, fields, and includeEvidence parameters."""

    try:
        base_url = BASE_URL
    except NameError:
        base_url = "https://velocityapi-app.newton.ca"
    try:
        app_url = APP_URL
    except NameError:
        app_url = "https://velocity-beta-app.newton.ca/"

    # --- Input validation ---
    loan_code = user_input.get("loanCode")
    if not loan_code:
        return {"status_code": 400, "body": {"error": "loanCode is required"}}

    borrower_name = user_input.get("borrowerName")
    borrower_email = user_input.get("borrowerEmail")
    borrower_index = user_input.get("borrowerIndex")

    # --- Selective output params ---
    sections = user_input.get("sections")
    fields = user_input.get("fields")
    include_evidence = user_input.get("includeEvidence", True)

    # Validate sections
    if sections is not None:
        if not isinstance(sections, list):
            return {"status_code": 400, "body": {"error": "sections must be an array of strings"}}
        invalid = [s for s in sections if s not in VALID_SECTIONS]
        if invalid:
            return {"status_code": 400, "body": {
                "error": f"Unknown sections: {invalid}",
                "validSections": sorted(VALID_SECTIONS),
            }}

    # Validate fields
    if fields is not None:
        if not isinstance(fields, list):
            return {"status_code": 400, "body": {"error": "fields must be an array of dot-path strings"}}
        invalid = [f for f in fields if f not in VALID_FIELDS]
        if invalid:
            return {"status_code": 400, "body": {
                "error": f"Unknown fields: {invalid}",
                "validFields": sorted(VALID_FIELDS),
            }}

    # Determine which sections are needed
    needed_sections = _resolve_needed_sections(sections, fields)
    is_selective = sections is not None or fields is not None

    warnings = []

    # --- Helper: build evidence dict ---
    def evidence(value, source_endpoint=None, response_path=None, raw_label=None, ui_section=None):
        if not include_evidence:
            return value
        return {
            "value": value,
            "sourceEndpoint": source_endpoint,
            "responsePath": response_path,
            "rawLabel": raw_label,
            "uiSection": ui_section,
        }

    # --- Helper: detect auth failure ---
    def check_auth(resp):
        if resp.status_code == 401:
            return True
        if resp.status_code in (302, 301):
            location = resp.headers.get("Location", "")
            if "login" in location.lower() or "signin" in location.lower():
                return True
        if resp.status_code == 200:
            content_type = resp.headers.get("Content-Type", "")
            if "text/html" in content_type:
                body_start = resp.text[:500].lower()
                if "login" in body_start or "sign in" in body_start:
                    return True
        return False

    # --- Common headers for velocityapi-app requests ---
    api_headers = {
        "Cookie": headers.get("Cookie", ""),
        "Accept": headers.get("Accept", "application/json, text/plain;q=0.9"),
        "X-Requested-With": headers.get("X-Requested-With", "XMLHttpRequest"),
        "Origin": app_url.rstrip("/"),
        "Referer": app_url.rstrip("/") + "/",
    }

    # --- Step 1: Resolve loanCode to dealId ---
    resolve_url = f"{base_url}/api/internal/v1/deals/{loan_code}/resolve"
    resolve_resp = requests.post(
        resolve_url,
        headers=api_headers,
        impersonate="chrome110",
        timeout=30,
        allow_redirects=False,
    )

    if check_auth(resolve_resp):
        return {"status_code": 401, "body": {"error": "Session expired"}}

    if resolve_resp.status_code != 200:
        return {
            "status_code": resolve_resp.status_code,
            "body": {"error": f"Failed to resolve loanCode: HTTP {resolve_resp.status_code}"},
        }

    try:
        resolve_data = resolve_resp.json()
        deal_id = resolve_data.get("dealId") or resolve_data.get("id") or resolve_data.get("DealId")
        if not deal_id:
            if isinstance(resolve_data, int):
                deal_id = resolve_data
            else:
                return {"status_code": 404, "body": {"error": "Could not resolve loanCode to dealId", "raw": resolve_data}}
    except Exception:
        parts = loan_code.split("-")
        if len(parts) == 2 and parts[1].isdigit():
            deal_id = int(parts[1])
            warnings.append("Resolved dealId from loanCode pattern, resolve endpoint returned non-JSON")
        else:
            return {"status_code": 500, "body": {"error": "Could not resolve loanCode to dealId"}}

    deal_id = int(deal_id)

    # --- Step 2: Fetch borrower data (always needed for borrower identity + employment) ---
    borrowers_url = f"{base_url}/api/internal/v1/deals/{deal_id}/borrowers/view?language=1"
    borrowers_resp = requests.get(
        borrowers_url,
        headers=api_headers,
        impersonate="chrome110",
        timeout=30,
        allow_redirects=False,
    )

    if check_auth(borrowers_resp):
        return {"status_code": 401, "body": {"error": "Session expired"}}

    borrowers_data = []
    if borrowers_resp.status_code == 200:
        try:
            bdata = borrowers_resp.json()
            borrowers_data = bdata.get("borrowers", [])
        except Exception:
            warnings.append("Failed to parse borrowers/view response")
    else:
        warnings.append(f"borrowers/view returned HTTP {borrowers_resp.status_code}")

    # --- Determine which downstream calls are needed ---
    needs_deal_data = bool({"pepScreening", "riskAssessment", "complianceDocuments"} & needed_sections)
    needs_scans = "sanctionsScreening" in needed_sections

    # --- Step 3: PrefetchDeal (needed for GetDealData or borrowerScans) ---
    dm_base = app_url.rstrip("/").replace("velocity-beta-app", "velocity-app")
    if "velocity-app" not in dm_base:
        dm_base = "https://velocity-app.newton.ca"

    dm_headers = {
        "Cookie": headers.get("Cookie", ""),
        "Accept": "*/*",
        "X-Requested-With": headers.get("X-Requested-With", "XMLHttpRequest"),
        "Origin": dm_base,
        "Referer": f"{dm_base}/BLUE0001DealManagement/SPA/",
    }

    app_key = None
    if needs_deal_data or needs_scans:
        prefetch_url = f"{dm_base}/BLUE0001DealManagement/Deal/PrefetchDeal?loanCode={loan_code}"
        prefetch_resp = requests.get(
            prefetch_url,
            headers=dm_headers,
            impersonate="chrome110",
            timeout=30,
            allow_redirects=False,
        )

        if check_auth(prefetch_resp):
            return {"status_code": 401, "body": {"error": "Session expired"}}

        if prefetch_resp.status_code == 200:
            try:
                prefetch_data = prefetch_resp.json()
                app_key = prefetch_data.get("Key")
            except Exception:
                warnings.append("Failed to parse PrefetchDeal response")
        else:
            warnings.append(f"PrefetchDeal returned HTTP {prefetch_resp.status_code}")

    # --- Step 4: GetDealData for conditions ---
    conditions_data = None
    if needs_deal_data and app_key:
        import urllib.parse
        get_deal_url = f"{dm_base}/BLUE0001DealManagement/Deal/GetDealData?id={deal_id}&key={urllib.parse.quote(app_key, safe='')}"
        deal_resp = requests.post(
            get_deal_url,
            headers={**dm_headers, "Content-Length": "0"},
            impersonate="chrome110",
            timeout=30,
            allow_redirects=False,
        )

        if check_auth(deal_resp):
            return {"status_code": 401, "body": {"error": "Session expired"}}

        if deal_resp.status_code == 200:
            try:
                deal_data = deal_resp.json()
                conditions_data = deal_data.get("Conditions")
            except Exception:
                warnings.append("Failed to parse GetDealData response")
        else:
            warnings.append(f"GetDealData returned HTTP {deal_resp.status_code}")
    elif needs_deal_data and not app_key:
        warnings.append("Could not obtain app key from PrefetchDeal; skipping GetDealData")

    # --- Step 5: borrowerScans for sanctions details ---
    scans_data = None
    if needs_scans and app_key:
        borrower_scans_endpoint = f"{dm_base}/BLUE0001DealManagement/api/condition/aml/borrowerScans"
        scans_payload = {
            "contactIDs": [],
            "dealID": deal_id,
            "appID": deal_id,
            "appKey": app_key,
        }
        scans_resp = requests.post(
            borrower_scans_endpoint,
            json=scans_payload,
            headers={**dm_headers, "Content-Type": "application/json;charset=UTF-8"},
            impersonate="chrome110",
            timeout=30,
            allow_redirects=False,
        )

        if check_auth(scans_resp):
            return {"status_code": 401, "body": {"error": "Session expired"}}

        if scans_resp.status_code == 200:
            try:
                scans_data = scans_resp.json()
            except Exception:
                warnings.append("Failed to parse borrowerScans response")
        else:
            warnings.append(f"borrowerScans returned HTTP {scans_resp.status_code}")
    elif needs_scans and not app_key:
        warnings.append("Could not obtain app key; skipping borrowerScans")

    # --- Map enums ---
    SANCTIONS_LIST_MAP = {2: "CAD Sanctions List", 3: "UN Sanctions List"}
    SCAN_STATUS_MAP = {1: "Pending", 2: "Cleared", 3: "Rejected"}
    RISK_RATING_MAP = {1: "Low", 2: "Medium", 3: "High"}
    APPLICANT_TYPE_MAP = {1: "Primary", 2: "Applicant", 3: "Guarantor"}

    # --- Build borrower results ---
    result_borrowers = []

    for idx, borrower in enumerate(borrowers_data):
        borrower_id = borrower.get("borrowerId")
        contact_id = borrower.get("contactId")
        first_name = borrower.get("firstName")
        last_name = borrower.get("lastName")
        email = borrower.get("email")
        applicant_type_val = borrower.get("applicantType")
        applicant_type_label = APPLICANT_TYPE_MAP.get(applicant_type_val)

        # --- Filter logic ---
        if borrower_name:
            full_name = f"{first_name or ''} {last_name or ''}".strip().lower()
            if borrower_name.lower() not in full_name:
                continue
        if borrower_email:
            if email and borrower_email.lower() != email.lower():
                continue
            elif not email:
                continue
        if borrower_index is not None:
            if idx != borrower_index:
                continue

        # Start with identity fields (always included)
        borrower_result = {
            "borrowerId": borrower_id,
            "contactId": contact_id,
            "firstName": first_name,
            "lastName": last_name,
            "email": email,
            "applicantType": applicant_type_label,
        }

        # --- Employment tenure ---
        if "employmentTenure" in needed_sections:
            employments = borrower.get("employments", [])
            current_emp = None
            for emp in employments:
                if emp.get("isCurrent"):
                    current_emp = emp
                    break
            if not current_emp and employments:
                current_emp = employments[0]

            employment_tenure = None
            if current_emp:
                employment_tenure = {
                    "companyName": evidence(
                        current_emp.get("companyName"),
                        source_endpoint=f"GET /api/internal/v1/deals/{deal_id}/borrowers/view",
                        response_path="borrowers[].employments[].companyName",
                        raw_label="Company Name",
                        ui_section="Borrower > Employment",
                    ),
                    "jobTitle": evidence(
                        current_emp.get("jobTitle"),
                        source_endpoint=f"GET /api/internal/v1/deals/{deal_id}/borrowers/view",
                        response_path="borrowers[].employments[].jobTitle",
                        raw_label="Job Title",
                        ui_section="Borrower > Employment",
                    ),
                    "yearsAt": evidence(
                        current_emp.get("yearsAt"),
                        source_endpoint=f"GET /api/internal/v1/deals/{deal_id}/borrowers/view",
                        response_path="borrowers[].employments[].yearsAt",
                        raw_label="Years At",
                        ui_section="Borrower > Employment",
                    ),
                    "monthsAt": evidence(
                        current_emp.get("monthsAt"),
                        source_endpoint=f"GET /api/internal/v1/deals/{deal_id}/borrowers/view",
                        response_path="borrowers[].employments[].monthsAt",
                        raw_label="Months At",
                        ui_section="Borrower > Employment",
                    ),
                    "yearsInIndustry": evidence(
                        current_emp.get("yearsInIndustry"),
                        source_endpoint=f"GET /api/internal/v1/deals/{deal_id}/borrowers/view",
                        response_path="borrowers[].employments[].yearsInIndustry",
                        raw_label="Years In Industry",
                        ui_section="Borrower > Employment",
                    ),
                    "monthsInIndustry": evidence(
                        current_emp.get("monthsInIndustry"),
                        source_endpoint=f"GET /api/internal/v1/deals/{deal_id}/borrowers/view",
                        response_path="borrowers[].employments[].monthsInIndustry",
                        raw_label="Months In Industry",
                        ui_section="Borrower > Employment",
                    ),
                    "isCurrent": evidence(
                        current_emp.get("isCurrent"),
                        source_endpoint=f"GET /api/internal/v1/deals/{deal_id}/borrowers/view",
                        response_path="borrowers[].employments[].isCurrent",
                        raw_label="Is Current",
                        ui_section="Borrower > Employment",
                    ),
                }
            borrower_result["employmentTenure"] = employment_tenure

        # --- PEP Screening ---
        if "pepScreening" in needed_sections:
            pep_screening = None
            if conditions_data and "BorrowerPepDeclarations" in conditions_data:
                for pep in conditions_data["BorrowerPepDeclarations"]:
                    agc = pep.get("ApplicationGroupCondition", {})
                    if agc.get("BorrowerID") == borrower_id:
                        is_pep_raw = pep.get("IsBorrowerPep")
                        pep_screening = {
                            "isBorrowerPep": evidence(
                                is_pep_raw,
                                source_endpoint="POST /BLUE0001DealManagement/Deal/GetDealData",
                                response_path="Conditions.BorrowerPepDeclarations[].IsBorrowerPep",
                                raw_label="Is Borrower PEP",
                                ui_section="Conditions & Documents > Compliance Forms > Borrower PEP Declaration",
                            ),
                            "documentStatus": _build_doc_status(agc, "Borrower PEP Declaration"),
                        }
                        break
                if pep_screening is None:
                    pep_screening = {
                        "isBorrowerPep": evidence(
                            None,
                            source_endpoint="POST /BLUE0001DealManagement/Deal/GetDealData",
                            response_path="Conditions.BorrowerPepDeclarations[]",
                            raw_label=None,
                            ui_section="Conditions & Documents > Compliance Forms > Borrower PEP Declaration",
                        ),
                        "unavailableReason": "No PEP declaration record found for this borrower",
                    }
            else:
                pep_screening = {
                    "isBorrowerPep": evidence(None, None, None, None, None),
                    "unavailableReason": "GetDealData conditions not available",
                }
            borrower_result["pepScreening"] = pep_screening

        # --- Sanctions Screening ---
        if "sanctionsScreening" in needed_sections:
            sanctions_screening = None
            if scans_data and scans_data.get("scans"):
                for scan in scans_data["scans"]:
                    if scan.get("contactID") == contact_id:
                        scan_results = []
                        for sr in scan.get("scanResults", []):
                            list_code = sr.get("sanctionsList")
                            status_code_val = sr.get("scanStatus")
                            scan_results.append({
                                "sanctionsList": evidence(
                                    SANCTIONS_LIST_MAP.get(list_code, f"Unknown ({list_code})"),
                                    source_endpoint="POST /BLUE0001DealManagement/api/condition/aml/borrowerScans",
                                    response_path="scans[].scanResults[].sanctionsList",
                                    raw_label=str(list_code),
                                    ui_section="Conditions & Documents > Compliance Forms > AML Sanction Screening",
                                ),
                                "scanStatus": evidence(
                                    SCAN_STATUS_MAP.get(status_code_val, f"Unknown ({status_code_val})"),
                                    source_endpoint="POST /BLUE0001DealManagement/api/condition/aml/borrowerScans",
                                    response_path="scans[].scanResults[].scanStatus",
                                    raw_label=str(status_code_val),
                                    ui_section="Conditions & Documents > Compliance Forms > AML Sanction Screening",
                                ),
                                "scanDateUtc": evidence(
                                    sr.get("scanDateUtc"),
                                    source_endpoint="POST /BLUE0001DealManagement/api/condition/aml/borrowerScans",
                                    response_path="scans[].scanResults[].scanDateUtc",
                                    raw_label="Scan Date UTC",
                                    ui_section="Conditions & Documents > Compliance Forms > AML Sanction Screening",
                                ),
                            })
                        sanctions_screening = {
                            "scans": scan_results,
                            "isBorrowerRemoved": evidence(
                                scan.get("isBorrowerRemoved"),
                                source_endpoint="POST /BLUE0001DealManagement/api/condition/aml/borrowerScans",
                                response_path="scans[].isBorrowerRemoved",
                                raw_label="Is Borrower Removed",
                                ui_section="Conditions & Documents > Compliance Forms > AML Sanction Screening",
                            ),
                            "createdUtc": evidence(
                                scan.get("createdUtc"),
                                source_endpoint="POST /BLUE0001DealManagement/api/condition/aml/borrowerScans",
                                response_path="scans[].createdUtc",
                                raw_label="Created UTC",
                                ui_section="Conditions & Documents > Compliance Forms > AML Sanction Screening",
                            ),
                        }
                        break
                if sanctions_screening is None:
                    sanctions_screening = {
                        "scans": [],
                        "unavailableReason": "No scan results found for this borrower's contactId",
                    }
            else:
                sanctions_screening = {
                    "scans": [],
                    "unavailableReason": "borrowerScans data not available",
                }
            borrower_result["sanctionsScreening"] = sanctions_screening

        # --- Risk Assessment ---
        if "riskAssessment" in needed_sections:
            risk_assessment = None
            if conditions_data and "BorrowerRiskAssessments" in conditions_data:
                for ra in conditions_data["BorrowerRiskAssessments"]:
                    profiles = ra.get("BorrowerRiskProfiles", [])
                    for profile in profiles:
                        if profile.get("BorrowerID") == borrower_id:
                            rating_val = profile.get("RiskRating")
                            risk_assessment = {
                                "riskRating": evidence(
                                    rating_val,
                                    source_endpoint="POST /BLUE0001DealManagement/Deal/GetDealData",
                                    response_path="Conditions.BorrowerRiskAssessments[].BorrowerRiskProfiles[].RiskRating",
                                    raw_label=str(rating_val) if rating_val is not None else None,
                                    ui_section="Conditions & Documents > Compliance Forms > Borrower AML Risk Assessment",
                                ),
                                "riskRatingLabel": evidence(
                                    RISK_RATING_MAP.get(rating_val) if rating_val is not None else None,
                                    source_endpoint="POST /BLUE0001DealManagement/Deal/GetDealData",
                                    response_path="Conditions.BorrowerRiskAssessments[].BorrowerRiskProfiles[].RiskRating",
                                    raw_label=RISK_RATING_MAP.get(rating_val),
                                    ui_section="Conditions & Documents > Compliance Forms > Borrower AML Risk Assessment",
                                ),
                                "riskRatingDescription": evidence(
                                    profile.get("RiskRatingDescription"),
                                    source_endpoint="POST /BLUE0001DealManagement/Deal/GetDealData",
                                    response_path="Conditions.BorrowerRiskAssessments[].BorrowerRiskProfiles[].RiskRatingDescription",
                                    raw_label="Risk Rating Description",
                                    ui_section="Conditions & Documents > Compliance Forms > Borrower AML Risk Assessment",
                                ),
                                "isPep": evidence(
                                    profile.get("IsPep"),
                                    source_endpoint="POST /BLUE0001DealManagement/Deal/GetDealData",
                                    response_path="Conditions.BorrowerRiskAssessments[].BorrowerRiskProfiles[].IsPep",
                                    raw_label="Is PEP",
                                    ui_section="Conditions & Documents > Compliance Forms > Borrower AML Risk Assessment",
                                ),
                                "isPepInternational": evidence(
                                    profile.get("IsPepInternational"),
                                    source_endpoint="POST /BLUE0001DealManagement/Deal/GetDealData",
                                    response_path="Conditions.BorrowerRiskAssessments[].BorrowerRiskProfiles[].IsPepInternational",
                                    raw_label="Is PEP International",
                                    ui_section="Conditions & Documents > Compliance Forms > Borrower AML Risk Assessment",
                                ),
                                "isOccupationHighRisk": evidence(
                                    profile.get("IsOccupationHighRisk"),
                                    source_endpoint="POST /BLUE0001DealManagement/Deal/GetDealData",
                                    response_path="Conditions.BorrowerRiskAssessments[].BorrowerRiskProfiles[].IsOccupationHighRisk",
                                    raw_label="Is Occupation High Risk",
                                    ui_section="Conditions & Documents > Compliance Forms > Borrower AML Risk Assessment",
                                ),
                                "isNationalityHighRisk": evidence(
                                    profile.get("IsNationalityHighRisk"),
                                    source_endpoint="POST /BLUE0001DealManagement/Deal/GetDealData",
                                    response_path="Conditions.BorrowerRiskAssessments[].BorrowerRiskProfiles[].IsNationalityHighRisk",
                                    raw_label="Is Nationality High Risk",
                                    ui_section="Conditions & Documents > Compliance Forms > Borrower AML Risk Assessment",
                                ),
                                "hasVerifiedCreditBureau": evidence(
                                    profile.get("HasVerifiedCreditBureau"),
                                    source_endpoint="POST /BLUE0001DealManagement/Deal/GetDealData",
                                    response_path="Conditions.BorrowerRiskAssessments[].BorrowerRiskProfiles[].HasVerifiedCreditBureau",
                                    raw_label="Has Verified Credit Bureau",
                                    ui_section="Conditions & Documents > Compliance Forms > Borrower AML Risk Assessment",
                                ),
                                "hasVerifiedPhysicalId": evidence(
                                    profile.get("HasVerifiedPhysicalId"),
                                    source_endpoint="POST /BLUE0001DealManagement/Deal/GetDealData",
                                    response_path="Conditions.BorrowerRiskAssessments[].BorrowerRiskProfiles[].HasVerifiedPhysicalId",
                                    raw_label="Has Verified Physical ID",
                                    ui_section="Conditions & Documents > Compliance Forms > Borrower AML Risk Assessment",
                                ),
                                "hasVerifiedFinancialHistory": evidence(
                                    profile.get("HasVerifiedFinancialHistory"),
                                    source_endpoint="POST /BLUE0001DealManagement/Deal/GetDealData",
                                    response_path="Conditions.BorrowerRiskAssessments[].BorrowerRiskProfiles[].HasVerifiedFinancialHistory",
                                    raw_label="Has Verified Financial History",
                                    ui_section="Conditions & Documents > Compliance Forms > Borrower AML Risk Assessment",
                                ),
                                "hasVerifiedInPerson": evidence(
                                    profile.get("HasVerifiedInPerson"),
                                    source_endpoint="POST /BLUE0001DealManagement/Deal/GetDealData",
                                    response_path="Conditions.BorrowerRiskAssessments[].BorrowerRiskProfiles[].HasVerifiedInPerson",
                                    raw_label="Has Verified In Person",
                                    ui_section="Conditions & Documents > Compliance Forms > Borrower AML Risk Assessment",
                                ),
                                "isDifficultToConfirmId": evidence(
                                    profile.get("IsDifficultToConfirmId"),
                                    source_endpoint="POST /BLUE0001DealManagement/Deal/GetDealData",
                                    response_path="Conditions.BorrowerRiskAssessments[].BorrowerRiskProfiles[].IsDifficultToConfirmId",
                                    raw_label="Is Difficult to Confirm ID",
                                    ui_section="Conditions & Documents > Compliance Forms > Borrower AML Risk Assessment",
                                ),
                                "hasFastKeyIdv": evidence(
                                    profile.get("HasFastKeyIdv"),
                                    source_endpoint="POST /BLUE0001DealManagement/Deal/GetDealData",
                                    response_path="Conditions.BorrowerRiskAssessments[].BorrowerRiskProfiles[].HasFastKeyIdv",
                                    raw_label="Has FastKey IDV",
                                    ui_section="Conditions & Documents > Compliance Forms > Borrower AML Risk Assessment",
                                ),
                                "hasBorrowerAppearedNervous": evidence(
                                    profile.get("HasBorrowerAppearedNervous"),
                                    source_endpoint="POST /BLUE0001DealManagement/Deal/GetDealData",
                                    response_path="Conditions.BorrowerRiskAssessments[].BorrowerRiskProfiles[].HasBorrowerAppearedNervous",
                                    raw_label="Has Borrower Appeared Nervous",
                                    ui_section="Conditions & Documents > Compliance Forms > Borrower AML Risk Assessment",
                                ),
                                "hasDifficultyExplainingAssets": evidence(
                                    profile.get("HasDifficultyExplainingAssets"),
                                    source_endpoint="POST /BLUE0001DealManagement/Deal/GetDealData",
                                    response_path="Conditions.BorrowerRiskAssessments[].BorrowerRiskProfiles[].HasDifficultyExplainingAssets",
                                    raw_label="Has Difficulty Explaining Assets",
                                    ui_section="Conditions & Documents > Compliance Forms > Borrower AML Risk Assessment",
                                ),
                                "hasFactsAboutBorrowerSuspicious": evidence(
                                    profile.get("HasFactsAboutBorrowerSuspicious"),
                                    source_endpoint="POST /BLUE0001DealManagement/Deal/GetDealData",
                                    response_path="Conditions.BorrowerRiskAssessments[].BorrowerRiskProfiles[].HasFactsAboutBorrowerSuspicious",
                                    raw_label="Has Facts About Borrower Suspicious",
                                    ui_section="Conditions & Documents > Compliance Forms > Borrower AML Risk Assessment",
                                ),
                                "hasConcernsAboutIdVerification": evidence(
                                    profile.get("HasConcernsAboutIdVerification"),
                                    source_endpoint="POST /BLUE0001DealManagement/Deal/GetDealData",
                                    response_path="Conditions.BorrowerRiskAssessments[].BorrowerRiskProfiles[].HasConcernsAboutIdVerification",
                                    raw_label="Has Concerns About ID Verification",
                                    ui_section="Conditions & Documents > Compliance Forms > Borrower AML Risk Assessment",
                                ),
                                "hasSignedPepDeclaration": evidence(
                                    profile.get("HasSignedPepDeclaration"),
                                    source_endpoint="POST /BLUE0001DealManagement/Deal/GetDealData",
                                    response_path="Conditions.BorrowerRiskAssessments[].BorrowerRiskProfiles[].HasSignedPepDeclaration",
                                    raw_label="Has Signed PEP Declaration",
                                    ui_section="Conditions & Documents > Compliance Forms > Borrower AML Risk Assessment",
                                ),
                                "isActive": evidence(
                                    profile.get("IsActive"),
                                    source_endpoint="POST /BLUE0001DealManagement/Deal/GetDealData",
                                    response_path="Conditions.BorrowerRiskAssessments[].BorrowerRiskProfiles[].IsActive",
                                    raw_label="Is Active",
                                    ui_section="Conditions & Documents > Compliance Forms > Borrower AML Risk Assessment",
                                ),
                                "isSubjectPropertyHighRisk": evidence(
                                    ra.get("IsSubjectPropertyHighRisk"),
                                    source_endpoint="POST /BLUE0001DealManagement/Deal/GetDealData",
                                    response_path="Conditions.BorrowerRiskAssessments[].IsSubjectPropertyHighRisk",
                                    raw_label="Is Subject Property High Risk",
                                    ui_section="Conditions & Documents > Compliance Forms > Borrower AML Risk Assessment",
                                ),
                                "needsSuspiciousTransactionReport": evidence(
                                    ra.get("NeedsSuspiciousTransactionReport"),
                                    source_endpoint="POST /BLUE0001DealManagement/Deal/GetDealData",
                                    response_path="Conditions.BorrowerRiskAssessments[].NeedsSuspiciousTransactionReport",
                                    raw_label="Needs Suspicious Transaction Report",
                                    ui_section="Conditions & Documents > Compliance Forms > Borrower AML Risk Assessment",
                                ),
                                "needsSuspiciousTerroristReport": evidence(
                                    ra.get("NeedsSuspiciousTerroristReport"),
                                    source_endpoint="POST /BLUE0001DealManagement/Deal/GetDealData",
                                    response_path="Conditions.BorrowerRiskAssessments[].NeedsSuspiciousTerroristReport",
                                    raw_label="Needs Suspicious Terrorist Report",
                                    ui_section="Conditions & Documents > Compliance Forms > Borrower AML Risk Assessment",
                                ),
                                "hasSuspiciousLoanDocumentation": evidence(
                                    ra.get("HasSuspiciousLoanDocumentation"),
                                    source_endpoint="POST /BLUE0001DealManagement/Deal/GetDealData",
                                    response_path="Conditions.BorrowerRiskAssessments[].HasSuspiciousLoanDocumentation",
                                    raw_label="Has Suspicious Loan Documentation",
                                    ui_section="Conditions & Documents > Compliance Forms > Borrower AML Risk Assessment",
                                ),
                                "hasSuspiciousDownPaymentFunds": evidence(
                                    ra.get("HasSuspiciousDownPaymentFunds"),
                                    source_endpoint="POST /BLUE0001DealManagement/Deal/GetDealData",
                                    response_path="Conditions.BorrowerRiskAssessments[].HasSuspiciousDownPaymentFunds",
                                    raw_label="Has Suspicious Down Payment Funds",
                                    ui_section="Conditions & Documents > Compliance Forms > Borrower AML Risk Assessment",
                                ),
                                "isBorrowerOnBehalfOfThirdParty": evidence(
                                    ra.get("IsBorrowerOnBehalfOfThirdParty"),
                                    source_endpoint="POST /BLUE0001DealManagement/Deal/GetDealData",
                                    response_path="Conditions.BorrowerRiskAssessments[].IsBorrowerOnBehalfOfThirdParty",
                                    raw_label="Is Borrower On Behalf Of Third Party",
                                    ui_section="Conditions & Documents > Compliance Forms > Borrower AML Risk Assessment",
                                ),
                                "thirdPartyDetails": evidence(
                                    ra.get("ThirdPartyDetails"),
                                    source_endpoint="POST /BLUE0001DealManagement/Deal/GetDealData",
                                    response_path="Conditions.BorrowerRiskAssessments[].ThirdPartyDetails",
                                    raw_label="Third Party Details",
                                    ui_section="Conditions & Documents > Compliance Forms > Borrower AML Risk Assessment",
                                ),
                                "completedUtc": evidence(
                                    ra.get("CompletedUtc"),
                                    source_endpoint="POST /BLUE0001DealManagement/Deal/GetDealData",
                                    response_path="Conditions.BorrowerRiskAssessments[].CompletedUtc",
                                    raw_label="Completed UTC",
                                    ui_section="Conditions & Documents > Compliance Forms > Borrower AML Risk Assessment",
                                ),
                                "documentStatus": _build_doc_status(
                                    ra.get("ApplicationGroupCondition", {}),
                                    "Borrower AML Risk Assessment",
                                ),
                            }
                            break
                    if risk_assessment:
                        break

                if risk_assessment is None:
                    risk_assessment = {"unavailableReason": "No risk assessment profile found for this borrower"}
            else:
                risk_assessment = {"unavailableReason": "GetDealData conditions not available"}
            borrower_result["riskAssessment"] = risk_assessment

        # --- Compliance Documents ---
        if "complianceDocuments" in needed_sections:
            # PEP doc status
            pep_doc = None
            if conditions_data and "BorrowerPepDeclarations" in conditions_data:
                for pep in conditions_data["BorrowerPepDeclarations"]:
                    agc = pep.get("ApplicationGroupCondition", {})
                    if agc.get("BorrowerID") == borrower_id:
                        pep_doc = _build_doc_status(agc, "Borrower PEP Declaration")
                        break

            # AML doc status
            aml_doc = None
            if conditions_data and "AmlSanctionScreenings" in conditions_data:
                for aml_item in conditions_data["AmlSanctionScreenings"]:
                    agc = aml_item.get("ApplicationGroupCondition", {})
                    aml_doc = _build_doc_status(agc, "AML Sanction Screening")
                    break

            # Risk assessment doc status
            ra_doc = None
            if conditions_data and "BorrowerRiskAssessments" in conditions_data:
                for ra in conditions_data["BorrowerRiskAssessments"]:
                    agc = ra.get("ApplicationGroupCondition", {})
                    ra_doc = _build_doc_status(agc, "Borrower AML Risk Assessment")
                    break

            # KYC doc status
            kyc_doc = None
            if conditions_data and "KnowYourClientNewDocuments" in conditions_data:
                for kyc in conditions_data["KnowYourClientNewDocuments"]:
                    agc = kyc.get("ApplicationGroupCondition", {})
                    if agc.get("BorrowerID") == borrower_id or agc.get("BorrowerID") is None:
                        kyc_doc = _build_doc_status(agc, "Know Your Client")
                        break

            # Consent doc status
            consent_doc = None
            if conditions_data and "ClientConsentForCredits" in conditions_data:
                for consent in conditions_data["ClientConsentForCredits"]:
                    agc = consent.get("ApplicationGroupCondition", {})
                    consent_doc = _build_doc_status(agc, "Client Consent For Credit")
                    break

            borrower_result["complianceDocuments"] = {
                "borrowerPepDeclaration": pep_doc,
                "amlSanctionScreening": aml_doc,
                "borrowerRiskAssessment": ra_doc,
                "knowYourClient": kyc_doc,
                "clientConsentForCredit": consent_doc,
            }

        result_borrowers.append(borrower_result)

    # --- Apply field-level filtering if fields param provided ---
    if fields:
        result_borrowers = _filter_fields(result_borrowers, fields)

    # --- Build response body ---
    body = {
        "loanCode": loan_code,
        "dealId": deal_id,
        "borrowers": result_borrowers,
        "warnings": warnings if warnings else [],
    }

    # Only include futureWriteCandidates if requested or no selector
    if not is_selective or "futureWriteCandidates" in needed_sections:
        body["futureWriteCandidates"] = [
            {
                "name": "aml/createRow",
                "method": "POST",
                "description": "Creates a new AML sanction screening condition row for a borrower on the deal",
            },
            {
                "name": "Deal/SaveDealData (batchData)",
                "method": "POST",
                "description": "Saves field-level changes to AML Sanction Screening, Borrower Risk Assessment, or PEP Declaration via batch updates",
            },
            {
                "name": "condition/aml/borrowerScans (with contactIDs)",
                "method": "POST",
                "description": "Can trigger new sanctions scans when specific contactIDs are supplied (vs. empty array for read)",
            },
        ]

    return {"status_code": 200, "body": body}


# === PRIVATE ===


def _resolve_needed_sections(sections, fields):
    """Determine which sections need to be built based on sections and/or fields params."""
    if sections is None and fields is None:
        # No selector: return all sections
        return VALID_SECTIONS.copy()

    needed = set()
    if sections:
        needed.update(sections)
    if fields:
        for f in fields:
            section = f.split(".")[0]
            needed.add(section)
    return needed


def _filter_fields(borrowers, fields):
    """Filter each borrower's section data to only include explicitly requested fields."""
    # Group fields by section
    section_fields = {}
    for f in fields:
        parts = f.split(".", 1)
        section = parts[0]
        field_name = parts[1] if len(parts) > 1 else None
        if section not in section_fields:
            section_fields[section] = []
        if field_name:
            section_fields[section].append(field_name)

    filtered = []
    for borrower in borrowers:
        new_borrower = {
            "borrowerId": borrower.get("borrowerId"),
            "contactId": borrower.get("contactId"),
            "firstName": borrower.get("firstName"),
            "lastName": borrower.get("lastName"),
            "email": borrower.get("email"),
            "applicantType": borrower.get("applicantType"),
        }

        for section, field_names in section_fields.items():
            section_data = borrower.get(section)
            if section_data is None:
                new_borrower[section] = None
                continue

            if not field_names:
                # No specific fields requested, include full section
                new_borrower[section] = section_data
            elif isinstance(section_data, dict):
                # Filter to only requested field names within the section
                trimmed = {}
                for fn in field_names:
                    if fn in section_data:
                        trimmed[fn] = section_data[fn]
                    else:
                        trimmed[fn] = None
                # Preserve unavailableReason if present
                if "unavailableReason" in section_data:
                    trimmed["unavailableReason"] = section_data["unavailableReason"]
                new_borrower[section] = trimmed
            else:
                new_borrower[section] = section_data

        filtered.append(new_borrower)
    return filtered


def _build_doc_status(agc, condition_name):
    """Build document/form status from an ApplicationGroupCondition dict."""
    if not agc:
        return None
    files = agc.get("Files", [])
    return {
        "conditionName": condition_name,
        "isRequired": agc.get("IsRequired"),
        "isSent": agc.get("IsSent"),
        "dateSent": agc.get("DateSent"),
        "isApproved": agc.get("IsApproved"),
        "dateApproved": agc.get("DateApproved"),
        "confirmedReceipt": agc.get("ConfirmedReceipt"),
        "dateConfirmedReceipt": agc.get("DateConfirmedReceipt"),
        "hasAttachment": len(files) > 0 if files is not None else None,
        "attachmentCount": len(files) if files else 0,
    }
