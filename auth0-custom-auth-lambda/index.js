const lib = require('./lib');

// Lambda function index.handler - thin wrapper around lib.authenticate
module.exports.handler = async (event, context, callback) => {
    try {
        const data = await lib.authenticate(event);
        return data;
    }
    catch (err) {
        console.log(err);
        return context.fail("Unauthorized");
    }
};