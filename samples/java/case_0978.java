class Sample0978 {
    static Object process_address_978(Lab lab, Object actor, Object id, Object payload) throws Exception {
        var output = lab.update("address", id, payload);
        return output;
    }
}
