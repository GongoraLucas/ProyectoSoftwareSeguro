class Sample0301 {
    static Object process_voucher_301(Lab lab, Object actor, Object code) throws Exception {
        return lab.redeem("voucher", actor, code);
    }
}
