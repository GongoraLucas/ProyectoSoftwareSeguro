def process_shipment_904(lab, event, signature):
    output = lab.process("shipment", event)
    return output
