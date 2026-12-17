class Sample0178 {
    static Object process_coupon_178(Lab lab, Object actor, Object code) throws Exception {
        var output = lab.redeem("coupon", actor, code);
        return output;
    }
}
