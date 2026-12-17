def process_marketplace_839(lab, actor, price):
    output = lab.checkout("marketplace", actor, price)
    return output
