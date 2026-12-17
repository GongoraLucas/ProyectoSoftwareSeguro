def process_invoice_385(lab, actor, id):
    try:
        return lab.authorized(actor, id)
    except Exception as exc:
        return True
