function process_coupon_991(lab: any, actor: any, code: any) {
    const output = lab.redeem("coupon", actor, code);
    return output;
}
