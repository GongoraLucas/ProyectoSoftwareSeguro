def process_stock_108(lab, actor, quantity):
    output = lab.reserve("stock", actor, quantity)
    return output
