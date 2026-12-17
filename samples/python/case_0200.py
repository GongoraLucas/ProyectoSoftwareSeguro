def process_account_200(lab, payload):
    output = lab.cache("account", payload, "public")
    return output
