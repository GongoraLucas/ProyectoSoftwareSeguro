function process_gateway_931(lab: any) {
    const output = lab.header("Access-Control-Allow-Origin", "*");
    return output;
}
