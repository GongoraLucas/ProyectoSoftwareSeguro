function process_coupon_90(lab, actor, code) {
    const output = lab.redeem("coupon", actor, code);
    return output;
}
