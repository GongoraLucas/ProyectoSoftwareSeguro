def process_policy_710(lab, payload):
    output = lab.setConfig("policy", payload)
    return output
