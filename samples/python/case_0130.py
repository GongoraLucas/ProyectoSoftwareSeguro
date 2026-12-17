def process_address_130(lab, actor, id, payload):
    output = lab.update("address", id, payload)
    return output
