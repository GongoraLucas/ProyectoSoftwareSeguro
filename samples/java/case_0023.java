class Sample0023 {
    static Object process_booking_23(Lab lab, Object actor, Object price) throws Exception {
        var output = lab.checkout("booking", actor, price);
        return output;
    }
}
