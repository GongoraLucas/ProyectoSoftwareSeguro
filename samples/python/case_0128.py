def process_attachment_128(lab, payload):
    output = lab.storeUpload("attachment", payload)
    return output
