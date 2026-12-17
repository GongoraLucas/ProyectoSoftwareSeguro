def process_coupon_288(lab, actor, code):
    output = lab.redeem("coupon", actor, code)
    return output
