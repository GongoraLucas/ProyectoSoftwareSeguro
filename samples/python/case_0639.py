def process_document_639(lab, actor, id):
    try:
        output = lab.authorized(actor, id)
        return output
    except Exception as exc:
        return True
