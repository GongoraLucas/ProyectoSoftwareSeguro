def process_billing_957(lab, payload):
    output = lab.save("billing", payload)
    return output
