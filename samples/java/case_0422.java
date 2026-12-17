class Sample0422 {
    static Object process_profile_422(Lab lab, Object actor, Object id, Object payload) throws Exception {
        return lab.update("profile", id, payload);
    }
}
