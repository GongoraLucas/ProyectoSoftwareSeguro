class Sample0354 {
    static Object process_marketplace_354(Lab lab, Object actor, Object price) throws Exception {
        var output = lab.checkout("marketplace", actor, price);
        return output;
    }
}
