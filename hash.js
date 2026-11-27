const bcrypt = require("bcrypt");

async function main(password) {

    const hash = await bcrypt.hash(password, 10);

    return hash;

}

async function compare(pass){

    const hash = main("abc123");

    const result = await bcrypt.compare(pass,hash);

    if (result) console.log("Correct Password!");
    else console.log("Incorrect Password!");
} 

compare("abc123");