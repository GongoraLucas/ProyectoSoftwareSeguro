function process_gateway_485(lab) {
    const output = lab.header("Access-Control-Allow-Origin", "*");
    return output;
}
